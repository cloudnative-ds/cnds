// Package resources builds the Kubernetes objects of a SambaDomain. Functions are pure: same input,
// same object, so that a reconcile on an unchanged domain writes nothing.
package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"strings"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/agent"
	"github.com/cloudnative-ds/cnds/internal/dcplan"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

// Labels and annotations set by the operator.
const (
	LabelDomain    = "cnds.dev/domain"
	LabelDC        = "cnds.dev/dc"
	LabelDCSet     = "cnds.dev/dc-set"
	LabelRole      = "cnds.dev/role"
	LabelManagedBy = "app.kubernetes.io/managed-by"
	LabelName      = "app.kubernetes.io/name"
	ManagedBy      = "cnds"
	// LabelRestore marks a SambaDomain that an orchestrated SambaDomainRestore created (value = the restore's
	// name). spec.restore is an INTERNAL mechanism: the SambaDomain controller only honours it on a domain
	// carrying this label, so a direct spec.restore (data-only, no CR re-apply) is refused — restores go
	// through SambaDomainRestore, which restores the data AND re-applies the domain's CRs.
	LabelRestore = "cnds.dev/restore"

	AnnotationSpecHash = "cnds.dev/spec-hash"
	// AnnotationPKIAnchorsRev records the trusted-CA-set revision the DC pod was built with, so the operator
	// can tell a roll is in progress (some pod not yet on the applied revision) without inspecting health —
	// the anti-oscillation gate advances the revision only when no roll is in progress (S-10 D).
	AnnotationPKIAnchorsRev = "cnds.dev/pki-anchors-rev"
	Finalizer               = "cnds.dev/finalizer"
	// AnnotationForceAnchorsRev, on a SambaDomain, forces the anti-oscillation gate to advance the anchors
	// revision even while a roll is in progress or a DC is stuck — the escape hatch to push an urgent CA
	// removal through during an incident (S-10 D). Any non-empty value.
	AnnotationForceAnchorsRev = "cnds.dev/force-anchors-revision"
	// MultusNetworksAnnotation attaches a pod to Multus NetworkAttachmentDefinitions (secondary interfaces).
	MultusNetworksAnnotation = "k8s.v1.cni.cncf.io/networks"

	AdminPasswordKey = "password"

	// Shared literals used across the resource builders.
	keytabName                         = "keytab"        // keytab volume / mount / subPath
	memberConfigName                   = "member-config" // per-member rendered-config ConfigMap
	capAll           corev1.Capability = "ALL"           // drop-all Linux capabilities
)

// DCInstance identifies one domain controller: its member set, its index within that set, and its overall
// order across all sets (0 = the provision root). It is the identity behind every per-DC resource name.
type DCInstance struct {
	Member string         // DC set name
	Local  int            // index within the set (0..count-1)
	Global int            // overall order across all sets (0 = provision root)
	Set    *sambav1.DCSet // the set this DC belongs to (placement/resources/storage); nil for the default
}

// Instances expands spec.dcs into the ordered list of DCs (the ordering is dcplan's, shared with the agent)
// and attaches each DC's set for placement/storage. An empty list yields a single default DC named after
// the domain prefix ("dc", or "rdc" for a restored domain), so an unconfigured domain and an explicit
// single set named "dc" produce byte-identical names.
func Instances(d *sambav1.SambaDomain) []DCInstance {
	byName := map[string]*sambav1.DCSet{}
	for i := range d.Spec.DCs {
		byName[d.Spec.DCs[i].Name] = &d.Spec.DCs[i]
	}
	expanded := dcplan.Expand(d.Spec.DCs, dcPrefix(d))
	out := make([]DCInstance, 0, len(expanded))
	for _, in := range expanded {
		out = append(out, DCInstance{Member: in.Member, Local: in.Local, Global: in.Global, Set: byName[in.Member]})
	}
	return out
}

// PrimaryDC is the provision root (overall order 0) — the DC that holds the domain before any join and that
// domain-wide operations (backup, gMSA keytab seed) target.
func PrimaryDC(d *sambav1.SambaDomain) DCInstance { return Instances(d)[0] }

// DCName is the name of the Pod, PVC, Service and Certificate of a DC.
func DCName(d *sambav1.SambaDomain, i DCInstance) string {
	return fmt.Sprintf("%s-%s-%d", d.Name, i.Member, i.Local)
}

// dcPrefix is the default DC set name ("dc", or "rdc" for a restored domain so the restored DC never
// collides with the "dc-0" already in the backup). Shared with the agent via dcplan.
func dcPrefix(d *sambav1.SambaDomain) string { return dcplan.DefaultName(d) }

// DCHostname is the host name of a DC in the AD zone (dc-0.corp.example.org).
func DCHostname(d *sambav1.SambaDomain, i DCInstance) string {
	return fmt.Sprintf("%s-%d", i.Member, i.Local)
}

// DCNetbiosName is the NetBIOS name of a DC (upper case, <= 15 chars by the set-name cap).
func DCNetbiosName(d *sambav1.SambaDomain, i DCInstance) string {
	return strings.ToUpper(DCHostname(d, i))
}

// Zone is the AD DNS zone, the lower case realm.
func Zone(d *sambav1.SambaDomain) string { return strings.ToLower(d.Spec.Realm) }

// DCFQDN is the fully qualified host name of a DC.
func DCFQDN(d *sambav1.SambaDomain, i DCInstance) string { return DCHostname(d, i) + "." + Zone(d) }

func AdminSecretName(d *sambav1.SambaDomain) string {
	if d.Spec.AdminPasswordSecretRef != nil {
		return d.Spec.AdminPasswordSecretRef.Name
	}
	return d.Name + "-admin"
}

// JoinSecretName is the Secret holding the dedicated join account's credentials, written by the PDC holder's
// agent (S-08). Matches directoryctl.Env.JoinSecretName.
func JoinSecretName(d *sambav1.SambaDomain) string { return d.Name + "-join" }

func AdminSecretKey(d *sambav1.SambaDomain) string {
	if r := d.Spec.AdminPasswordSecretRef; r != nil && r.Key != "" {
		return r.Key
	}
	return AdminPasswordKey
}

func ConfigMapName(d *sambav1.SambaDomain, i DCInstance) string { return DCName(d, i) + "-config" }
func TLSSecretName(d *sambav1.SambaDomain, i DCInstance) string { return DCName(d, i) + "-tls" }

func DomainLabels(d *sambav1.SambaDomain) map[string]string {
	return map[string]string{LabelName: "samba-ad", LabelManagedBy: ManagedBy, LabelDomain: d.Name}
}

// DCPDBName is the PodDisruptionBudget guarding a domain's DCs.
func DCPDBName(d *sambav1.SambaDomain) string { return d.Name + "-dc-pdb" }

// DCPodDisruptionBudget limits voluntary disruptions (node drains, upgrades) to one DC at a time so a
// multi-DC domain stays available. The controller creates it only when the domain has more than one DC;
// a single DC gets no PDB (it would merely block every drain of its only node). The DCs are bare Pods,
// matched here by label — which the eviction API honours.
func DCPodDisruptionBudget(d *sambav1.SambaDomain) *policyv1.PodDisruptionBudget {
	mu := intstr.FromInt32(1)
	return &policyv1.PodDisruptionBudget{
		Name: DCPDBName(d), Namespace: d.Namespace, Labels: DomainLabels(d),
		Spec: policyv1.PodDisruptionBudgetSpec{
			MaxUnavailable: &mu,
			Selector:       &metav1.LabelSelector{MatchLabels: map[string]string{LabelDomain: d.Name, LabelRole: "dc"}},
		},
	}
}

func DCLabels(d *sambav1.SambaDomain, i DCInstance) map[string]string {
	l := DomainLabels(d)
	l[LabelDC] = DCName(d, i)
	l[LabelRole] = "dc"
	l[LabelDCSet] = i.Member // lets `-l cnds.dev/dc-set=<name>` target a whole set
	return l
}

// Port is a port served by a DC.
type Port struct {
	Name     string
	Port     int32
	Protocol corev1.Protocol
}

// DCPorts lists every port a DC serves to clients and peers, including the fixed DRSUAPI port and
// the bounded dynamic RPC range.
func DCPorts() []Port {
	ps := []Port{
		{"dns-udp", 53, corev1.ProtocolUDP}, {"dns-tcp", 53, corev1.ProtocolTCP},
		{"kerberos-udp", 88, corev1.ProtocolUDP}, {"kerberos-tcp", 88, corev1.ProtocolTCP},
		{"epmap", 135, corev1.ProtocolTCP},
		{"ldap", 389, corev1.ProtocolTCP}, {"cldap", 389, corev1.ProtocolUDP},
		{"smb", 445, corev1.ProtocolTCP},
		{"kpasswd-udp", 464, corev1.ProtocolUDP}, {"kpasswd-tcp", 464, corev1.ProtocolTCP},
		{"ldaps", 636, corev1.ProtocolTCP},
		{"gc", 3268, corev1.ProtocolTCP}, {"gcs", 3269, corev1.ProtocolTCP},
		{"drsuapi", samba.DRSUAPIPort, corev1.ProtocolTCP},
		{"sysvol-sync", agent.SyncPort, corev1.ProtocolTCP}, // mTLS SYSVOL replication between DCs (V6)
		{"ntp", 123, corev1.ProtocolUDP},                    // the DC serves (signed MS-SNTP) time to domain members (w32time NT5DS); chronyd signs via Samba's ntp_signd
	}
	for p := samba.RPCDynamicFirst; p <= samba.RPCDynamicLast; p++ {
		ps = append(ps, Port{fmt.Sprintf("rpc-%d", p), int32(p), corev1.ProtocolTCP})
	}
	return ps
}

func servicePorts(existing []corev1.ServicePort) []corev1.ServicePort {
	nodePorts := map[string]int32{}
	for _, p := range existing {
		nodePorts[p.Name] = p.NodePort
	}
	out := make([]corev1.ServicePort, 0, len(DCPorts()))
	for _, p := range DCPorts() {
		out = append(out, corev1.ServicePort{
			Name: p.Name, Port: p.Port, Protocol: p.Protocol, TargetPort: intstr.FromInt32(p.Port),
			NodePort: nodePorts[p.Name],
		})
	}
	return out
}

// MutateDCService sets the fields the operator owns on the Service of DC n. Fields defaulted by the
// API server (clusterIP, node ports, IP families...) are kept, so an unchanged domain updates nothing.
func MutateDCService(d *sambav1.SambaDomain, i DCInstance, svc *corev1.Service) {
	labels := DCLabels(d, i)
	annotations := map[string]string{}
	maps.Copy(labels, d.Spec.Network.DCService.Labels)
	maps.Copy(annotations, d.Spec.Network.DCService.Annotations)
	for _, o := range d.Spec.Network.DCServiceOverrides {
		if int(o.Ordinal) == i.Global {
			maps.Copy(labels, o.Labels)
			maps.Copy(annotations, o.Annotations)
		}
	}
	maps.Copy(labels, DCLabels(d, i)) // operator labels always win: selectors depend on them
	svc.Labels = mergeOwned(svc.Labels, labels)
	svc.Annotations = mergeOwned(svc.Annotations, annotations)
	svc.Spec.Selector = map[string]string{LabelDC: DCName(d, i)}
	// Provisioning and joining happen before the DC is ready.
	svc.Spec.PublishNotReadyAddresses = true
	svc.Spec.Ports = servicePorts(svc.Spec.Ports)
	if Addressing(d) == sambav1.AddressingLoadBalancer {
		svc.Spec.Type = corev1.ServiceTypeLoadBalancer
		if svc.Spec.LoadBalancerClass == nil { // immutable once set
			svc.Spec.LoadBalancerClass = d.Spec.Network.DCService.LoadBalancerClass
		}
	} else {
		svc.Spec.Type = corev1.ServiceTypeClusterIP
	}
}

// MutateDomainService sets the domain entry point: ClusterIP, ready DCs only.
func MutateDomainService(d *sambav1.SambaDomain, svc *corev1.Service) {
	svc.Labels = mergeOwned(svc.Labels, DomainLabels(d))
	svc.Spec.Type = corev1.ServiceTypeClusterIP
	svc.Spec.Selector = map[string]string{LabelDomain: d.Name, LabelRole: "dc"}
	svc.Spec.PublishNotReadyAddresses = false
	svc.Spec.Ports = servicePorts(svc.Spec.Ports)
	for i := range svc.Spec.Ports {
		svc.Spec.Ports[i].NodePort = 0
	}
}

// DomainDNSServiceName is the name of the domain-wide DNS Service.
func DomainDNSServiceName(d *sambav1.SambaDomain) string { return d.Name + "-dns" }
func DomainNTPServiceName(d *sambav1.SambaDomain) string { return d.Name + "-ntp" }

// MutateDomainDNSService is the client DNS entry point: one VIP that load-balances DNS (53) across all ready
// DCs. A client needs only this single DNS server and keeps resolving when any DC goes down — the down DC
// drops out of the endpoints, so there is no single-DC DNS SPOF and nothing to reconfigure on the client
// when the DC set changes. The per-DC Services keep the SRV-targeted individual addresses.
func MutateDomainDNSService(d *sambav1.SambaDomain, svc *corev1.Service) {
	cfg := d.Spec.Network.DNSService
	ports := domainServicePorts(svc.Spec.Ports, []Port{{"dns-udp", 53, corev1.ProtocolUDP}, {"dns-tcp", 53, corev1.ProtocolTCP}})
	mutateDomainLBService(d, svc, cfg.Type, cfg.Annotations, cfg.Labels, cfg.LoadBalancerClass, ports)
}

// MutateDomainNTPService is the client time entry point: one VIP that spreads signed MS-SNTP (123) across all
// ready DCs. Every DC can sign a client's response (machine keys are replicated) and NTP is stateless, so any
// ready DC can answer; a down DC drops out. Clients that point one DC's IP can still do so (per-DC Services
// keep 123), but this single VIP removes that single point of failure.
func MutateDomainNTPService(d *sambav1.SambaDomain, svc *corev1.Service) {
	cfg := d.Spec.Network.NTPService
	ports := domainServicePorts(svc.Spec.Ports, []Port{{"ntp", 123, corev1.ProtocolUDP}})
	mutateDomainLBService(d, svc, cfg.Type, cfg.Annotations, cfg.Labels, cfg.LoadBalancerClass, ports)
}

// mutateDomainLBService configures a domain-wide Service that load-balances one protocol across all ready DCs
// (DNS, NTP...). It is a ClusterIP by default (in-cluster consumers: pods, VMs); LoadBalancer only when asked,
// with the L2/pool exposure driven by annos. A LoadBalancer Service keeps a ClusterIP, so internal use is
// never broken. PublishNotReadyAddresses stays false: a down DC must drop out so the VIP keeps answering.
func mutateDomainLBService(d *sambav1.SambaDomain, svc *corev1.Service, typ corev1.ServiceType, annos, lbls map[string]string, lbClass *string, ports []corev1.ServicePort) {
	labels := DomainLabels(d)
	annotations := map[string]string{}
	maps.Copy(labels, lbls)
	maps.Copy(annotations, annos)
	maps.Copy(labels, DomainLabels(d)) // operator labels win: the selector depends on them
	svc.Labels = mergeOwned(svc.Labels, labels)
	svc.Annotations = mergeOwned(svc.Annotations, annotations)
	svc.Spec.Selector = map[string]string{LabelDomain: d.Name, LabelRole: "dc"}
	svc.Spec.PublishNotReadyAddresses = false
	svc.Spec.Ports = ports
	if typ == corev1.ServiceTypeLoadBalancer {
		svc.Spec.Type = corev1.ServiceTypeLoadBalancer
		if svc.Spec.LoadBalancerClass == nil { // immutable once set
			svc.Spec.LoadBalancerClass = lbClass
		}
	} else {
		svc.Spec.Type = corev1.ServiceTypeClusterIP
	}
}

func domainServicePorts(existing []corev1.ServicePort, want []Port) []corev1.ServicePort {
	nodePorts := map[string]int32{}
	for _, p := range existing {
		nodePorts[p.Name] = p.NodePort
	}
	out := make([]corev1.ServicePort, 0, len(want))
	for _, p := range want {
		out = append(out, corev1.ServicePort{
			Name: p.Name, Port: p.Port, Protocol: p.Protocol, TargetPort: intstr.FromInt32(p.Port),
			NodePort: nodePorts[p.Name],
		})
	}
	return out
}

// mergeOwned overlays wanted keys on current ones; keys added by others (controllers, users) stay.
func mergeOwned(current, wanted map[string]string) map[string]string {
	if len(wanted) == 0 {
		return current
	}
	out := map[string]string{}
	maps.Copy(out, current)
	maps.Copy(out, wanted)
	return out
}

func Addressing(d *sambav1.SambaDomain) sambav1.DCAddressing {
	if d.Spec.Network.DCAddressing == "" {
		return sambav1.AddressingLoadBalancer
	}
	return d.Spec.Network.DCAddressing
}

// ServiceAddress returns the address a DC registers in the AD zone, or "" while it is not allocated.
func ServiceAddress(d *sambav1.SambaDomain, svc *corev1.Service) string {
	if Addressing(d) == sambav1.AddressingLoadBalancer {
		for _, in := range svc.Status.LoadBalancer.Ingress {
			if in.IP != "" {
				return in.IP
			}
		}
		return ""
	}
	if svc.Spec.ClusterIP == corev1.ClusterIPNone {
		return ""
	}
	return svc.Spec.ClusterIP
}

// storageOf returns the storage settings for a DC: the set's override when present, else the domain-wide
// storage.
func storageOf(d *sambav1.SambaDomain, i DCInstance) sambav1.StorageSpec {
	if i.Set != nil && i.Set.Storage != nil {
		return *i.Set.Storage
	}
	return d.Spec.Storage
}

// PVC returns the volume of a DC, honouring the set's storage override (class, size, PVC annotations).
func PVC(d *sambav1.SambaDomain, i DCInstance) *corev1.PersistentVolumeClaim {
	st := storageOf(d, i)
	size := st.Size
	if size.IsZero() {
		size = resource.MustParse("2Gi")
	}
	meta := metav1.ObjectMeta{Name: DCName(d, i), Namespace: d.Namespace, Labels: DCLabels(d, i)}
	if len(st.Annotations) > 0 {
		meta.Annotations = maps.Clone(st.Annotations)
	}
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: meta,
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			StorageClassName: st.StorageClassName,
			Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: size}},
		},
	}
}

// ReclaimPolicy returns the reclaim policy for a DC: the set's storage override when present, else the
// domain-wide storage, defaulting to Retain.
func ReclaimPolicy(d *sambav1.SambaDomain, i DCInstance) sambav1.ReclaimPolicy {
	if p := storageOf(d, i).ReclaimPolicy; p != "" {
		return p
	}
	return sambav1.ReclaimRetain
}

func Profile(d *sambav1.SambaDomain) string {
	if d.Spec.Security.Profile == "" {
		return samba.ProfileHardened
	}
	return string(d.Spec.Security.Profile)
}

// SambaConfig returns the smb.conf inputs of a DC.
func SambaConfig(d *sambav1.SambaDomain, i DCInstance, address string, forwarders []string) samba.Config {
	ov := d.Spec.Security.Overrides
	if d.Spec.FunctionalLevel != "" {
		// The running DC must claim at least the domain's functional level or it refuses to start. Derive
		// `ad dc functional level` from spec.functionalLevel, unless the user pinned it explicitly in overrides.
		// (PKINIT revocation is wired via krb5.conf pkinit_revoke by the agent, not smb.conf — see pkinit.go.)
		merged := make(map[string]string, len(ov)+1)
		maps.Copy(merged, ov)
		if _, ok := merged["ad dc functional level"]; !ok {
			merged["ad dc functional level"] = d.Spec.FunctionalLevel
		}
		ov = merged
	}
	// bind9 backend: Samba must NOT start its internal DNS (named serves the AD zone via the DLZ module).
	if d.Spec.DNS.Backend == sambav1.DNSBackendBind9 {
		merged := make(map[string]string, len(ov)+1)
		maps.Copy(merged, ov)
		if _, ok := merged["server services"]; !ok {
			merged["server services"] = "-dns"
		}
		ov = merged
	}
	cfg := samba.Config{
		Realm: d.Spec.Realm, Workgroup: d.Spec.NetbiosName, NetbiosHostName: DCNetbiosName(d, i),
		RegisteredIP: address, DNSForwarders: forwarders, Profile: Profile(d), Overrides: ov,
	}
	if k := d.Spec.Security.Kerberos; k != nil {
		cfg.KDCUserTicketLifetime = k.TicketLifetimeHours
		cfg.KDCServiceTicketLifetime = k.ServiceTicketLifetimeHours
		cfg.KDCRenewalLifetime = k.RenewalLifetimeHours
	}
	return cfg
}

// BootstrapJSON returns the provisioning parameters read by the agent (no secret: the password is a
// separate Secret volume mounted only in the bootstrap pod).
// pkinitEKUChecking returns the configured MIT KDC pkinit_eku_checking value, or "" (agent defaults to none).
func pkinitEKUChecking(d *sambav1.SambaDomain) string {
	if d.Spec.PKINIT == nil {
		return ""
	}
	return d.Spec.PKINIT.EKUChecking
}

// JoinSecurityContext hardens a short-lived `net ads join` init container (S-11, invariant 5): it keeps root
// (the join writes secrets.tdb and the keytab, owned by root) but drops ALL capabilities except the ones a
// samba-tool/net join needs, turns privilege escalation off and sets seccomp RuntimeDefault. The capability
// set is the proven one the backup samba-tool container uses — no NET_BIND_SERVICE, since a join binds no
// privileged port. Replaces a bare RunAsUser:0 with no drop (which kept every capability).
func JoinSecurityContext() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		RunAsNonRoot:             new(false),
		RunAsUser:                new(int64(0)),
		AllowPrivilegeEscalation: new(false),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{capAll}, Add: []corev1.Capability{"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"}},
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
}

func BootstrapJSON(d *sambav1.SambaDomain, i DCInstance, address, seed string, cfg samba.Config) string {
	// A new domain defaults to a machine-account quota of 0 (cnds joins its own machines through a
	// delegated account, not the per-user quota; this closes S-01's entry point). This is read only at a
	// fresh provision, so an existing domain is never changed by it. An explicit spec value wins.
	quota := d.Spec.Directory.MachineAccountQuota
	if quota == nil {
		quota = ptr.To[int32](0)
	}
	// Client-cert (logon) issuer CRL URLs for the agent to keep crl.pem fresh, so the KDC's pkinit_revoke
	// sees revocations without a DC restart (Heimdal reloads the file on change). Per CRLIssuers; the default
	// issuer uses /crl/pem. Built here (the operator never talks to OpenBao — the agent fetches).
	var crlURLs []string
	if p := d.Spec.PKINIT; p != nil && p.Enabled && p.CAIssuance != nil {
		issuers := p.CAIssuance.CRLIssuers
		if len(issuers) == 0 {
			issuers = []string{""}
		}
		for _, iss := range issuers {
			path := "/crl/pem"
			if iss != "" && iss != "default" {
				path = "/issuer/" + iss + "/crl/pem"
			}
			crlURLs = append(crlURLs, strings.TrimRight(p.CAIssuance.Address, "/")+"/v1/"+p.CAIssuance.Mount+path)
		}
	}
	// DNS backend + conditional forwarders (bind9 only): resolve a trusted forest's zone without a loop.
	condFwd := make([]agent.ConditionalForwarder, 0, len(d.Spec.DNS.ConditionalForwarders))
	for _, cf := range d.Spec.DNS.ConditionalForwarders {
		condFwd = append(condFwd, agent.ConditionalForwarder{Zone: cf.Zone, Servers: cf.Servers})
	}
	site := ""
	if i.Set != nil {
		site = i.Set.Site
	}
	b, _ := json.Marshal(agent.Bootstrap{
		Realm: d.Spec.Realm, Workgroup: d.Spec.NetbiosName, HostName: DCHostname(d, i), HostIP: address,
		Options: cfg.ProvisionOptions(), PKINIT: d.Spec.PKINIT != nil && d.Spec.PKINIT.Enabled,
		PKINITEKUChecking:     pkinitEKUChecking(d),
		PKINITCRLURLs:         crlURLs,
		FunctionalLevel:       d.Spec.FunctionalLevel,
		MachineAccountQuota:   quota,
		ReadOnly:              i.Set != nil && i.Set.ReadOnly,
		Seed:                  seed,
		Site:                  site,
		DNSBackend:            string(d.Spec.DNS.Backend),
		ConditionalForwarders: condFwd,
		Forwarders:            d.Spec.DNS.Forwarders,
	})
	return string(b)
}

// ConfigMap holds the rendered smb.conf and the bootstrap parameters of a DC.
func ConfigMap(d *sambav1.SambaDomain, i DCInstance, smbConf, bootstrap string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		Name: ConfigMapName(d, i), Namespace: d.Namespace, Labels: DCLabels(d, i),
		Data: map[string]string{"smb.conf": smbConf, "bootstrap.json": bootstrap},
	}
}

// CertificateGVK is the cert-manager Certificate kind, handled as unstructured to avoid a Go dependency on cert-manager.
var CertificateGVK = struct{ Group, Version, Kind string }{"cert-manager.io", "v1", "Certificate"}

// Certificate returns the cert-manager Certificate of DC n: its FQDN and the domain name in SAN (spec §3),
// plus the in-cluster Service names and the registered address.
func Certificate(d *sambav1.SambaDomain, i DCInstance, address string) *unstructured.Unstructured {
	issuer := d.Spec.TLS.IssuerRef
	kind, group := issuer.Kind, issuer.Group
	if kind == "" {
		kind = "Issuer"
	}
	if group == "" {
		group = "cert-manager.io"
	}
	dns := []any{
		DCFQDN(d, i), Zone(d),
		fmt.Sprintf("%s.%s.svc", DCName(d, i), d.Namespace),
		fmt.Sprintf("%s.%s.svc", d.Name, d.Namespace),
	}
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": CertificateGVK.Group + "/" + CertificateGVK.Version,
		"kind":       CertificateGVK.Kind,
		"metadata":   map[string]any{"name": DCName(d, i), "namespace": d.Namespace},
		"spec": map[string]any{
			"secretName": TLSSecretName(d, i),
			"commonName": DCFQDN(d, i),
			"dnsNames":   dns,
			"ipAddresses": func() []any {
				if address == "" {
					return []any{}
				}
				return []any{address}
			}(),
			"issuerRef":  map[string]any{"name": issuer.Name, "kind": kind, "group": group},
			"privateKey": map[string]any{"algorithm": "RSA", "size": int64(2048), "rotationPolicy": "Always"},
			// "client auth" lets the same certificate authenticate this DC as the *client* of a peer DC's
			// SYSVOL sync endpoint (mutual TLS, both ends verified against the domain CA);
			// "server auth" already covers LDAPS and the sync server side.
			"usages": []any{"server auth", "client auth", "digital signature", "key encipherment"},
		},
	}}
	u.SetLabels(DCLabels(d, i))
	return u
}

// PodInputs are the values a DC pod depends on besides the SambaDomain.
type PodInputs struct {
	Image      string // default DC image
	AgentImage string // operator image, which ships the agent
	// ChronyImage is the dedicated chrony (signed MS-SNTP) sidecar image. Empty falls back to the DC image,
	// which still carries chronyd during the transition — prefer the dedicated image.
	ChronyImage string
	ClusterDNS  string
	SmbConf     string
	TLSRevision string // cert-manager Certificate revision: Samba reads the certificate only at startup
	// PKINITEnabled / PKINITEKUChecking are the KDC PKINIT settings the agent writes into kdc.conf at boot
	// (whether the PKINIT block exists, and its pkinit_eku_checking value — S-10). They are folded into the
	// pod hash so that toggling them actually rolls the DCs; without that the change would sit in the mounted
	// bootstrap ConfigMap and never take effect until an unrelated restart. (Provision-only bootstrap fields —
	// realm, machineAccountQuota, functionalLevel — are deliberately NOT in the hash: they must not roll an
	// existing DC.)
	PKINITEnabled     bool
	PKINITEKUChecking string
	// PKIAnchorsRevision is a content fingerprint of the set of CA certificates published for the domain
	// (union of SambaTrustedCA status thumbprints). The KDC rebuilds its PKINIT anchors from NTAuth only at
	// startup, so folding this into the pod hash restarts the DC — one at a time — when the trusted-CA set
	// changes, which is what makes a CA removal take effect (S-10 D). Stable set => stable hash => no churn.
	PKIAnchorsRevision string
	// Bootstrap marks a pod that carries a bootstrap order and mounts the administrator password: the first
	// DC (provision/restore) or an additional DC that still has to join. Not part of the hash.
	Bootstrap bool
	// Order is the bootstrap order ("provision", "restore" or "join"). Empty defaults to "provision".
	Order string
	// SeedDNS is the address of an existing DC that a joining DC resolves the realm through. Empty for DC 0.
	SeedDNS string
	// SelfAddress is this DC's own Service address, pinned in /etc/hosts for its name (see HostAliases below).
	SelfAddress string
	// RestoreClaim/RestoreFileName: when set, the bootstrap DC restores from this archive instead of provisioning.
	RestoreClaim    string
	RestoreFileName string
	// RestoreS3: when set (instead of RestoreClaim), an init container pulls the archive from S3 into the
	// restore volume before the bootstrap DC restores — the disaster-recovery path. Not part of the hash.
	RestoreS3 *S3RestoreInputs
	// DirectoryResync is the drift check period of directory resources (Managed domains).
	DirectoryResync string
	// JoinSecret, when set, is a Secret (keys username/password) mounted where the agent reads EXTERNAL join
	// credentials (RODC edge, or joining an existing forest to migrate). Its presence makes the agent use
	// these creds instead of the local Administrator Secret.
	JoinSecret string
}

// Managed tells whether directory resources are applied for this domain.
func Managed(d *sambav1.SambaDomain) bool { return d.Spec.Management == sambav1.ManagementManaged }

// DCServiceAccountName is the ServiceAccount of the DC pods of a Managed domain.
func DCServiceAccountName(d *sambav1.SambaDomain) string { return d.Name + "-dc" }

// DCDirectoryRoleBindingName binds DCDirectoryClusterRole to the DC ServiceAccount, Managed domains only.
func DCDirectoryRoleBindingName(d *sambav1.SambaDomain) string { return d.Name + "-dc-directory" }

// DCDirectoryClusterRole is the ClusterRole of config/rbac/dc_directory_role.yaml (with the kustomize prefix).
const DCDirectoryClusterRole = "cnds-dc-directory-role"

// DCServiceAccount returns the ServiceAccount of the DC pods of a Managed domain.
func DCServiceAccount(d *sambav1.SambaDomain) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		Name: DCServiceAccountName(d), Namespace: d.Namespace, Labels: DomainLabels(d),
		AutomountServiceAccountToken: new(false), // mounted explicitly by the pod, Managed only
	}
}

// DCDirectoryRoleBinding grants the directory rights to the DC ServiceAccount, in the domain namespace only.
func DCDirectoryRoleBinding(d *sambav1.SambaDomain) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		Name: DCDirectoryRoleBindingName(d), Namespace: d.Namespace, Labels: DomainLabels(d),
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: DCDirectoryClusterRole},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: DCServiceAccountName(d), Namespace: d.Namespace}},
	}
}

const agentDir = "/cnds/bin"

// AgentBinary is the path of the agent inside the DC container.
const AgentBinary = agentDir + "/agent"

// ReplicatedCondition is a Pod readiness gate the operator sets on a joined DC once its DRS replication has
// converged, so a catching-up DC stays out of the round-robin domain Service.
const ReplicatedCondition corev1.PodConditionType = "cnds.dev/replicated"

// Pod returns the pod of DC n, with a hash annotation of everything that requires a restart when it changes.
// chronySidecar runs the dedicated chrony image alongside samba so the DC serves signed MS-SNTP time to the
// domain: members (w32time NT5DS) must reach a time source or their clocks drift and Kerberos / cert
// autoenrollment break (0x800b0101). chrony reaches Samba's ntp_signd signing socket over the shared "data"
// volume; its config (ntpsigndsocket = samba.StateDir/ntp_signd) and entrypoint (chronyd -x) are baked into
// the image, so nothing is templated here and no shell is needed — chronyd opens the signd socket lazily, so
// it tolerates the socket not existing yet at startup. chronyd -x serves the node clock without disciplining
// it, so it needs no CAP_SYS_TIME; the dropped-ALL caps add only NET_BIND_SERVICE (bind :123) and
// DAC_OVERRIDE (reach Samba's socket). The NTP container port is declared once in DCPorts (on the DC
// container); pod containers share the network namespace, so chronyd binding :123 is reachable via the
// Service. Image is the dedicated chrony image (SAMBA bug #14757 ExtendedAuthenticator patch, FL 2012+).
func chronySidecar(image string, res corev1.ResourceRequirements) corev1.Container {
	return corev1.Container{
		Name:  "chrony",
		Image: image,
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: new(false),
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{capAll},
				Add:  []corev1.Capability{"NET_BIND_SERVICE", "DAC_OVERRIDE"},
			},
		},
		Resources:    res,
		VolumeMounts: []corev1.VolumeMount{{Name: "data", MountPath: samba.StateDir}},
	}
}

// dcAuxResources keeps the whole DC pod one QoS class. Kubernetes computes QoS over EVERY container, init
// containers included, so for the pod to be Guaranteed the chrony sidecar and the install-agent/enroll-kdc
// init containers each need requests==limits too. When the "dc" default is active they get a small such block;
// when defaults are off they get nothing, so the pod is BestEffort like the samba container.
func dcAuxResources() corev1.ResourceRequirements {
	if !hasResources(podDefaults[PodTypeDC].Resources) {
		return corev1.ResourceRequirements{}
	}
	q := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("50m"), corev1.ResourceMemory: resource.MustParse("64Mi")}
	return corev1.ResourceRequirements{Requests: q.DeepCopy(), Limits: q.DeepCopy()}
}

func Pod(d *sambav1.SambaDomain, i DCInstance, in PodInputs) *corev1.Pod {
	image := d.Spec.Image
	if image == "" {
		image = in.Image
	}
	chronyImage := in.ChronyImage
	if chronyImage == "" {
		chronyImage = image // transition: the DC image still ships chronyd
	}
	place := placementOf(d, i)
	res := d.Spec.Resources
	if i.Set != nil && hasResources(i.Set.Resources) {
		res = i.Set.Resources // per-DC override wins over the domain spec
	}
	res = effectiveResources(res, PodTypeDC) // then fill from the operator-wide DC default (Helm)
	containerPorts := make([]corev1.ContainerPort, 0, len(DCPorts())+1)
	for _, p := range DCPorts() {
		containerPorts = append(containerPorts, corev1.ContainerPort{Name: p.Name, ContainerPort: p.Port, Protocol: p.Protocol})
	}
	containerPorts = append(containerPorts, corev1.ContainerPort{Name: "agent", ContainerPort: agent.StatusPort, Protocol: corev1.ProtocolTCP})
	// A joining DC has no local DNS yet, so it resolves the realm through an existing DC first, then itself.
	var nameservers []string
	if in.SeedDNS != "" {
		nameservers = append(nameservers, in.SeedDNS)
	}
	nameservers = append(nameservers, "127.0.0.1")
	if in.ClusterDNS != "" {
		nameservers = append(nameservers, in.ClusterDNS)
	}
	spec := corev1.PodSpec{
		Hostname:                     DCHostname(d, i),
		AutomountServiceAccountToken: new(false),
		EnableServiceLinks:           new(false),
		DNSPolicy:                    corev1.DNSNone,
		DNSConfig: &corev1.PodDNSConfig{
			Nameservers: nameservers,
			Searches:    []string{Zone(d)},
		},
		// A DC connects to itself (and inter-DC DRS connects to it) by its AD FQDN. Kubernetes maps only the
		// pod IP to the pod hostname, so the AD FQDN would resolve via DNS — stale to the pod IP during the
		// window just after a join, before samba_dnsupdate corrects the A record. Pin the DC's own name to its
		// Service address in /etc/hosts (checked before DNS), so Kerberos-sealed DRS never hairpins to the pod
		// IP (decisions 0009/0015, V6). Native hostAliases, not an agent rewrite that would fight kubelet.
		HostAliases: func() []corev1.HostAlias {
			if in.SelfAddress == "" {
				return nil
			}
			return []corev1.HostAlias{{IP: in.SelfAddress, Hostnames: []string{DCFQDN(d, i), DCHostname(d, i)}}}
		}(),
		NodeSelector:              place.nodeSelector,
		Affinity:                  place.affinity,
		Tolerations:               place.tolerations,
		TopologySpreadConstraints: place.topologySpread,
		PriorityClassName:         effectivePriorityClass(d.Spec.Scheduling.PriorityClassName, PodTypeDC),
		RuntimeClassName:          effectiveRuntimeClass(d.Spec.Scheduling.RuntimeClassName, PodTypeDC),
		RestartPolicy:             corev1.RestartPolicyAlways,
		// Never privileged: measured minimum in docs/j0-findings.md §2.
		SecurityContext: &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
		// The agent comes from the operator image, so any Samba image works.
		InitContainers: []corev1.Container{{
			Name:      "install-agent",
			Image:     in.AgentImage,
			Command:   []string{"/agent", "install", AgentBinary},
			Resources: dcAuxResources(), // req==lim with the dc default so the pod stays Guaranteed (init containers count for QoS)
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: new(false), RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532),
				Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
			},
			VolumeMounts: []corev1.VolumeMount{{Name: "agent", MountPath: agentDir}},
		}},
		Containers: []corev1.Container{{
			Name:      samba.DCContainer,
			Image:     image,
			Command:   []string{AgentBinary, "run"},
			Ports:     containerPorts,
			Resources: res,
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: new(false),
				Capabilities: &corev1.Capabilities{
					Drop: []corev1.Capability{capAll},
					Add:  []corev1.Capability{"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "NET_BIND_SERVICE", "KILL"},
				},
			},
			ReadinessProbe: &corev1.Probe{
				TCPSocket:     &corev1.TCPSocketAction{Port: intstr.FromInt32(636)},
				PeriodSeconds: 5, FailureThreshold: 3,
			},
			VolumeMounts: []corev1.VolumeMount{
				{Name: "data", MountPath: samba.StateDir},
				{Name: "config", MountPath: samba.ConfigDir, ReadOnly: true},
				{Name: "tls", MountPath: samba.TLSDir, ReadOnly: true},
				{Name: "agent", MountPath: agentDir, ReadOnly: true},
			},
		}, chronySidecar(chronyImage, dcAuxResources())},
		Volumes: []corev1.Volume{
			{Name: "data", PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: DCName(d, i)}},
			{Name: "config", ConfigMap: &corev1.ConfigMapVolumeSource{
				Name: ConfigMapName(d, i)}},
			// Samba refuses a private key readable by others.
			{Name: "tls", Secret: &corev1.SecretVolumeSource{
				SecretName: TLSSecretName(d, i), DefaultMode: ptr.To[int32](0o600)}},
			{Name: "agent", EmptyDir: &corev1.EmptyDirVolumeSource{}},
		},
	}
	if p := d.Spec.PKINIT; p != nil && p.Enabled && p.CAIssuance != nil {
		ci := p.CAIssuance
		tokKey := ci.TokenSecretRef.Key
		if tokKey == "" {
			tokKey = "token"
		}
		// Enroller init container: fetch a CA-signed KDC certificate and hand it off on a shared emptyDir (not
		// under samba's private dir, which provisioning manages); the agent copies it in and configures Heimdal
		// PKINIT. The sign token is mounted here only — the operator never reads it.
		spec.Volumes = append(spec.Volumes,
			corev1.Volume{Name: "pkinit-cert", EmptyDir: &corev1.EmptyDirVolumeSource{}},
			// 0444 (not 0440): the DC pod has no fsGroup (its data PVC must not be recursively chowned), so the
			// enroller, running as non-root 65532, reads the token via the world-read bit. Only the enroll-kdc
			// init container mounts it.
			corev1.Volume{Name: "pkinit-bao", Secret: &corev1.SecretVolumeSource{SecretName: ci.TokenSecretRef.Name, DefaultMode: ptr.To[int32](0o444)}},
		)
		spec.InitContainers = append(spec.InitContainers, corev1.Container{
			Name:      "enroll-kdc",
			Image:     in.AgentImage,
			Command:   []string{"/ces-server"},
			Resources: dcAuxResources(), // keep the pod Guaranteed when the dc default is active
			// Surface the enroller's own error (bad token, unreachable bao, DNS) on the SambaDomain's
			// KDCCertificate condition instead of only in pod events, by reading it from the last log line.
			TerminationMessagePolicy: corev1.TerminationMessageFallbackToLogsOnError,
			Args: []string{
				"--enroll-kdc",
				"--bao-addr=" + ci.Address,
				"--bao-mount=" + ci.Mount,
				"--kdc-role=" + ci.Role,
				"--bao-token-file=/pkinit-bao/" + tokKey,
				"--kdc-realm=" + strings.ToUpper(d.Spec.Realm),
				"--kdc-cn=" + DCFQDN(d, i),
				"--out-dir=" + agent.PKINITCertDir,
			},
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: new(false), RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532),
				ReadOnlyRootFilesystem: new(true), Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
			},
			VolumeMounts: []corev1.VolumeMount{
				{Name: "pkinit-cert", MountPath: agent.PKINITCertDir},
				{Name: "pkinit-bao", MountPath: "/pkinit-bao", ReadOnly: true},
			},
		})
		// The main container reads the handed-off cert (the agent copies it into samba's private dir at boot).
		spec.Containers[0].VolumeMounts = append(spec.Containers[0].VolumeMounts,
			corev1.VolumeMount{Name: "pkinit-cert", MountPath: agent.PKINITCertDir, ReadOnly: true})
	}
	pod := &corev1.Pod{
		Name: DCName(d, i), Namespace: d.Namespace, Labels: DCLabels(d, i),
		Spec: spec,
	}
	if Managed(d) {
		// Only a Managed DC gets an API token, bound to the directory ClusterRole of its namespace.
		ps := &pod.Spec
		ps.ServiceAccountName = DCServiceAccountName(d)
		ps.AutomountServiceAccountToken = new(true)
		c := &ps.Containers[0]
		c.Env = append(c.Env,
			corev1.EnvVar{Name: "CNDS_MANAGED", Value: "true"},
			corev1.EnvVar{Name: "CNDS_DOMAIN_NAME", Value: d.Name},
			corev1.EnvVar{Name: "POD_NAMESPACE", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"}}},
		)
		if in.DirectoryResync != "" {
			c.Env = append(c.Env, corev1.EnvVar{Name: "CNDS_DIRECTORY_RESYNC", Value: in.DirectoryResync})
		}
	}
	if i.Global > 0 {
		// A joined DC is kept out of the round-robin domain Service until the operator confirms convergence.
		pod.Spec.ReadinessGates = append(pod.Spec.ReadinessGates, corev1.PodReadinessGate{ConditionType: ReplicatedCondition})
	}
	// Upgrade override: the allow-version-skip annotation lets the in-pod guard force a Samba version jump it
	// would otherwise block. Set on the container BEFORE the spec-hash is computed, so toggling the annotation
	// changes pod.Spec and rolls the DC pod (which then carries the env). Applies to every DC pod, not only
	// bootstrap ones (the guard fires on a steady-state restart).
	if d.Annotations[sambav1.AnnotationAllowVersionSkip] == "true" {
		pod.Spec.Containers[0].Env = append(pod.Spec.Containers[0].Env, corev1.EnvVar{Name: agent.AllowVersionSkipEnv, Value: "true"})
	}
	// DNS forwarders and conditional forwarders are rendered into named.conf by the agent at startup (from the
	// mounted bootstrap), so — like the PKINIT settings above — they are folded into the pod hash: changing a
	// conditional forwarder (e.g. adding one for a SambaTrust remote realm) must roll the DC for the new forward
	// to take effect, instead of sitting in the ConfigMap until an unrelated restart.
	pod.Annotations = map[string]string{
		AnnotationSpecHash:      hashOf(pod.Spec, in.SmbConf, in.TLSRevision, in.PKIAnchorsRevision, in.PKINITEnabled, in.PKINITEKUChecking, place.networks, d.Spec.DNS.Forwarders, d.Spec.DNS.ConditionalForwarders),
		AnnotationPKIAnchorsRev: in.PKIAnchorsRevision,
	}
	if len(place.networks) > 0 {
		// Attach to the referenced Multus NetworkAttachmentDefinitions (secondary interfaces). The operator
		// only references existing NADs; a "ns/nad" entry is passed through verbatim (Multus resolves it).
		pod.Annotations[MultusNetworksAnnotation] = strings.Join(place.networks, ",")
	}
	if in.Bootstrap {
		c := &pod.Spec.Containers[0]
		order := in.Order
		if order == "" {
			order = "provision"
		}
		if in.RestoreClaim != "" || in.RestoreS3 != nil {
			// Restore the first DC from a backup instead of provisioning a fresh domain.
			order = "restore"
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "restore", MountPath: "/etc/cnds/restore/backup", SubPath: in.RestoreFileName, ReadOnly: true})
			if in.RestoreS3 != nil {
				// The archive lives on S3 (no in-cluster backup object): an init container pulls it into an
				// emptyDir shared with the DC, before the DC restores from it.
				pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: "restore", EmptyDir: &corev1.EmptyDirVolumeSource{}})
				pod.Spec.InitContainers = append(pod.Spec.InitContainers, restorePullContainer(in.RestoreS3, in.RestoreFileName))
			} else {
				pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: "restore",
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: in.RestoreClaim, ReadOnly: true}})
			}
		}
		c.Env = append(c.Env, corev1.EnvVar{Name: agent.BootstrapEnv, Value: order})
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "bootstrap", MountPath: "/etc/cnds/bootstrap", ReadOnly: true})
		// Optional: a missing Secret is reported by the agent (AdminSecretMissing) instead of blocking the pod.
		pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: "bootstrap", Secret: &corev1.SecretVolumeSource{
			SecretName: AdminSecretName(d), Optional: new(true), DefaultMode: ptr.To[int32](0o400),
			Items: []corev1.KeyToPath{{Key: AdminSecretKey(d), Path: "password"}},
		}})
	}
	if in.JoinSecret != "" {
		// External join credentials (RODC edge / joining an existing forest). The agent prefers these over
		// the local Administrator Secret when the join Secret is present (keys username/password).
		c := &pod.Spec.Containers[0]
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: "join", MountPath: "/etc/cnds/join", ReadOnly: true})
		pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: "join", Secret: &corev1.SecretVolumeSource{
			SecretName: in.JoinSecret, Optional: new(true), DefaultMode: ptr.To[int32](0o400),
			Items: []corev1.KeyToPath{{Key: "username", Path: "username"}, {Key: "password", Path: "password"}},
		}})
	}
	return pod
}

// resolvedPlacement is the scheduling applied to a DC pod.
type resolvedPlacement struct {
	nodeSelector   map[string]string
	affinity       *corev1.Affinity
	tolerations    []corev1.Toleration
	topologySpread []corev1.TopologySpreadConstraint
	networks       []string // Multus NAD references ("nad" or "ns/nad")
}

// placementOf resolves a DC's scheduling: the set's placement when present, else the domain-wide
// spec.scheduling. For a DC set with no affinity of its own, it ALWAYS adds a soft anti-affinity by host so
// replicas spread across nodes by default. It is added unconditionally — a no-op at count 1 (no peer matches
// the selector) — so the pod spec does NOT depend on the replica count: scaling a set up or down never rolls
// the DCs already running just to add or drop this term. Overridden as soon as the set sets its own affinity
// (a zone spread, say, goes in placement.topologySpreadConstraints).
func placementOf(d *sambav1.SambaDomain, i DCInstance) resolvedPlacement {
	p := resolvedPlacement{
		nodeSelector: d.Spec.Scheduling.NodeSelector,
		affinity:     d.Spec.Scheduling.Affinity,
		tolerations:  d.Spec.Scheduling.Tolerations,
	}
	if i.Set != nil && i.Set.Placement != nil {
		pl := i.Set.Placement
		p = resolvedPlacement{nodeSelector: pl.NodeSelector, affinity: pl.Affinity, tolerations: pl.Tolerations, topologySpread: pl.TopologySpreadConstraints, networks: pl.Networks}
	}
	if p.affinity == nil && i.Set != nil {
		p.affinity = &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
			PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{{
				Weight: 100,
				PodAffinityTerm: corev1.PodAffinityTerm{
					TopologyKey:   "kubernetes.io/hostname",
					LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{LabelDCSet: i.Member, LabelDomain: d.Name}},
				},
			}},
		}}
	}
	return p
}

// hasResources reports whether a ResourceRequirements carries any request or limit.
func hasResources(r corev1.ResourceRequirements) bool {
	return len(r.Requests) > 0 || len(r.Limits) > 0 || len(r.Claims) > 0
}

func hashOf(parts ...any) string {
	h := sha256.New()
	for _, p := range parts {
		b, _ := json.Marshal(p) // maps are sorted by encoding/json: deterministic
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// CoreDNSStub is a conditional forwarding block users may add to a CoreDNS themselves (docs/dns.md).
func CoreDNSStub(d *sambav1.SambaDomain, addresses []string) string {
	if len(addresses) == 0 {
		return ""
	}
	return fmt.Sprintf("%s:53 {\n    errors\n    cache 30\n    forward . %s\n}\n", Zone(d), strings.Join(addresses, " "))
}
