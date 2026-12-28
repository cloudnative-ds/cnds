package resources

import (
	"encoding/json"
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/agent"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

// RadiusName is the Kubernetes workload base name: <domain>-rad-<name>.
func RadiusName(sr *sambav1.SambaRadius) string { return sr.Spec.DomainRef.Name + "-rad-" + sr.Name }

// RadiusTLSSecret is the Secret cert-manager fills with the RADIUS server certificate.
func RadiusTLSSecret(sr *sambav1.SambaRadius) string { return RadiusName(sr) + "-tls" }

// RadiusClientsConfigName holds the non-secret NAS list (name + subnet).
func RadiusClientsConfigName(sr *sambav1.SambaRadius) string { return RadiusName(sr) + "-clients" }

// RadiusLabels identify the RADIUS pod and service.
func RadiusLabels(sr *sambav1.SambaRadius) map[string]string {
	return map[string]string{"app.kubernetes.io/name": "samba-radius", "app.kubernetes.io/instance": sr.Name,
		LabelDomain: sr.Spec.DomainRef.Name}
}

// RadiusCertificate is the cert-manager Certificate for the EAP server certificate.
func RadiusCertificate(sr *sambav1.SambaRadius) *unstructured.Unstructured {
	issuer := sr.Spec.TLS.IssuerRef
	kind, group := issuer.Kind, issuer.Group
	if kind == "" {
		kind = "Issuer"
	}
	if group == "" {
		group = "cert-manager.io"
	}
	dns := fmt.Sprintf("%s.%s.svc", RadiusName(sr), sr.Namespace)
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": CertificateGVK.Group + "/" + CertificateGVK.Version,
		"kind":       CertificateGVK.Kind,
		"metadata":   map[string]any{"name": RadiusName(sr), "namespace": sr.Namespace},
		"spec": map[string]any{
			"secretName": RadiusTLSSecret(sr),
			"commonName": dns,
			"dnsNames":   []any{dns, sr.Name},
			"issuerRef":  map[string]any{"name": issuer.Name, "kind": kind, "group": group},
			"privateKey": map[string]any{"algorithm": "RSA", "size": int64(2048), "rotationPolicy": "Always"},
			"usages":     []any{"server auth", "digital signature", "key encipherment"},
		},
	}}
	u.SetLabels(RadiusLabels(sr))
	return u
}

// RadiusClientsConfigMap renders the non-secret NAS list consumed by the pod entrypoint (the shared secrets
// are mounted separately and never pass through the operator).
func RadiusClientsConfigMap(sr *sambav1.SambaRadius) *corev1.ConfigMap {
	var b strings.Builder
	for _, c := range sr.Spec.Clients {
		// Each line is read back as "name subnet" by the pod entrypoint; a space or newline in subnet would
		// split the line and inject an extra NAS client into clients.conf (N-03). Skip malformed entries (the
		// CRD pattern also rejects them). Name is already pattern-validated.
		if strings.ContainsAny(c.Subnet, " \t\r\n") || strings.ContainsAny(c.Name, " \t\r\n") {
			continue
		}
		fmt.Fprintf(&b, "%s %s\n", c.Name, c.Subnet)
	}
	return &corev1.ConfigMap{
		Name: RadiusClientsConfigName(sr), Namespace: sr.Namespace, Labels: RadiusLabels(sr),
		Data: map[string]string{"subnets": b.String()},
	}
}

// RadiusService is the RADIUS endpoint (auth 1812, accounting 1813, UDP).
func RadiusService(sr *sambav1.SambaRadius) *corev1.Service {
	t := sr.Spec.ServiceType
	if t == "" {
		t = corev1.ServiceTypeClusterIP
	}
	return &corev1.Service{
		Name: RadiusName(sr), Namespace: sr.Namespace, Labels: RadiusLabels(sr),
		Spec: corev1.ServiceSpec{
			Type:     t,
			Selector: RadiusLabels(sr),
			Ports: []corev1.ServicePort{
				{Name: "auth", Port: 1812, Protocol: corev1.ProtocolUDP, TargetPort: intstr.FromInt32(1812)},
				{Name: "acct", Port: 1813, Protocol: corev1.ProtocolUDP, TargetPort: intstr.FromInt32(1813)},
			},
		},
	}
}

// RadiusInputs are the values a RADIUS pod needs besides the SambaRadius.
type RadiusInputs struct {
	Image      string
	AgentImage string // operator image, which ships the agent
	// The following are set only when a password method requires a domain join.
	NeedsJoin        bool
	Realm            string // upper-case realm
	Workgroup        string
	KDC              string // DC address (pod DNS nameserver + krb5 KDC)
	NetbiosName      string // machine account name (<= 15 chars)
	ServicePrincipal string // rlm_krb5 service principal (host/<fqdn>)
	JoinSecret       string
	JoinUserKey      string
	JoinPassKey      string
}

// RadiusMemberSmbConf is a minimal member smb.conf: just enough for `net ads join` and the dedicated
// keytab the join init container drops for FreeRADIUS.
func RadiusMemberSmbConf(in RadiusInputs) string {
	var b strings.Builder
	b.WriteString("[global]\n")
	fmt.Fprintf(&b, "\trealm = %s\n", in.Realm)
	fmt.Fprintf(&b, "\tworkgroup = %s\n", in.Workgroup)
	fmt.Fprintf(&b, "\tnetbios name = %s\n", in.NetbiosName)
	b.WriteString("\tsecurity = ADS\n")
	b.WriteString("\tkerberos method = dedicated keytab\n")
	fmt.Fprintf(&b, "\tdedicated keytab file = %s\n", agent.MemberKeytab)
	b.WriteString("\tprivate dir = " + samba.StateDir + "/private\n")
	b.WriteString("\tstate directory = " + samba.StateDir + "\n")
	b.WriteString("\tcache directory = " + samba.StateDir + "\n")
	b.WriteString("\tlock directory = " + samba.StateDir + "\n")
	b.WriteString("\tdisable netbios = yes\n")
	b.WriteString("\tsmb ports = 445\n")
	return b.String()
}

// RadiusMemberConfigMap holds the member smb.conf and member.json read by the join init container.
func RadiusMemberConfigMap(sr *sambav1.SambaRadius, in RadiusInputs) *corev1.ConfigMap {
	member, _ := json.Marshal(agent.MemberConfig{Realm: in.Realm, Workgroup: in.Workgroup})
	krb5 := fmt.Sprintf("[libdefaults]\n\tdefault_realm = %s\n\tdns_lookup_kdc = false\n\tdns_lookup_realm = false\n[realms]\n\t%s = {\n\t\tkdc = %s\n\t}\n", in.Realm, in.Realm, in.KDC)
	return &corev1.ConfigMap{
		Name: sr.Name + "-member", Namespace: sr.Namespace, Labels: RadiusLabels(sr),
		Data: map[string]string{"smb.conf": RadiusMemberSmbConf(in), "member.json": string(member), "krb5.conf": krb5},
	}
}

// RadiusDeployment runs FreeRADIUS. EAP-TLS needs no join; a password method (ttls-pap/peap) adds a join
// init container that drops a machine keytab for rlm_krb5, while radiusd stays unprivileged.
func RadiusDeployment(sr *sambav1.SambaRadius, in RadiusInputs) *appsv1.Deployment {
	clientCAKey := sr.Spec.ClientCAKey
	if clientCAKey == "" {
		clientCAKey = "ca.crt"
	}
	mounts := []corev1.VolumeMount{
		{Name: "tls", MountPath: "/op/tls", ReadOnly: true},
		{Name: "clientca", MountPath: "/op/clientca", ReadOnly: true},
		{Name: "clients-meta", MountPath: "/op/clients-meta", ReadOnly: true},
		{Name: "runtime", MountPath: "/run"},
	}
	volumes := []corev1.Volume{
		{Name: "tls", Secret: &corev1.SecretVolumeSource{SecretName: RadiusTLSSecret(sr)}},
		{Name: "clientca", Secret: &corev1.SecretVolumeSource{
			SecretName: sr.Spec.ClientCASecretRef.Name,
			Items:      []corev1.KeyToPath{{Key: clientCAKey, Path: "ca.crt"}},
		}},
		{Name: "clients-meta", ConfigMap: &corev1.ConfigMapVolumeSource{
			Name: RadiusClientsConfigName(sr),
		}},
		{Name: "runtime", EmptyDir: &corev1.EmptyDirVolumeSource{}},
	}
	for _, c := range sr.Spec.Clients {
		vol := "secret-" + c.Name
		mounts = append(mounts, corev1.VolumeMount{Name: vol, MountPath: "/op/clients-secret/" + c.Name, ReadOnly: true})
		volumes = append(volumes, corev1.Volume{Name: vol,
			Secret: &corev1.SecretVolumeSource{SecretName: c.SecretRef.Name, Items: []corev1.KeyToPath{{Key: "secret", Path: "secret"}}}})
	}
	env := []corev1.EnvVar{{Name: "CNDS_RADIUS_METHODS", Value: strings.Join(sr.Spec.Methods, ",")}}

	var initContainers []corev1.Container
	podSec := &corev1.PodSecurityContext{FSGroup: new(int64(95)), SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}}
	podSpec := corev1.PodSpec{
		AutomountServiceAccountToken: new(false),
		EnableServiceLinks:           new(false),
		NodeSelector:                 sr.Spec.Scheduling.NodeSelector,
		Affinity:                     sr.Spec.Scheduling.Affinity,
		Tolerations:                  sr.Spec.Scheduling.Tolerations,
		PriorityClassName:            effectivePriorityClass(sr.Spec.Scheduling.PriorityClassName, PodTypeRadius),
		RuntimeClassName:             effectiveRuntimeClass(sr.Spec.Scheduling.RuntimeClassName, PodTypeRadius),
		SecurityContext:              podSec,
	}

	if in.NeedsJoin {
		// Member keytab brick: a join init container drops the machine keytab for rlm_krb5.
		env = append(env,
			corev1.EnvVar{Name: "CNDS_RADIUS_REALM", Value: in.Realm},
			corev1.EnvVar{Name: "CNDS_RADIUS_KDC", Value: in.KDC},
			corev1.EnvVar{Name: "CNDS_RADIUS_SPN", Value: in.ServicePrincipal},
		)
		mounts = append(mounts,
			corev1.VolumeMount{Name: keytabName, MountPath: "/op/keytab", ReadOnly: true},
			corev1.VolumeMount{Name: memberConfigName, MountPath: "/etc/krb5.conf.d/cnds.conf", SubPath: "krb5.conf", ReadOnly: true})
		volumes = append(volumes,
			corev1.Volume{Name: "agent", EmptyDir: &corev1.EmptyDirVolumeSource{}},
			corev1.Volume{Name: "state", EmptyDir: &corev1.EmptyDirVolumeSource{}},
			corev1.Volume{Name: keytabName, EmptyDir: &corev1.EmptyDirVolumeSource{}},
			corev1.Volume{Name: memberConfigName, ConfigMap: &corev1.ConfigMapVolumeSource{
				Name: sr.Name + "-member"}},
			corev1.Volume{Name: "join", Secret: &corev1.SecretVolumeSource{
				SecretName: in.JoinSecret, DefaultMode: ptr.To[int32](0o400),
				Items: joinItems(in.JoinUserKey, in.JoinPassKey)}},
		)
		joinMounts := []corev1.VolumeMount{
			{Name: "agent", MountPath: agentDir, ReadOnly: true},
			{Name: "state", MountPath: samba.StateDir},
			{Name: memberConfigName, MountPath: samba.ConfigDir, ReadOnly: true},
			{Name: "join", MountPath: "/etc/cnds/join", ReadOnly: true},
			{Name: keytabName, MountPath: "/op/keytab"},
		}
		initContainers = []corev1.Container{
			{Name: "install-agent", Image: in.AgentImage, Command: []string{"/agent", "install", AgentBinary},
				VolumeMounts: []corev1.VolumeMount{{Name: "agent", MountPath: agentDir}}},
			{Name: "join", Image: in.Image, Command: []string{AgentBinary, "join"},
				Env:          []corev1.EnvVar{{Name: agent.BootstrapEnv, Value: "provision"}},
				VolumeMounts: joinMounts,
				// The join needs root (net ads join writes secrets.tdb and the keytab); it runs briefly. Root
				// kept, but all caps dropped bar the join's, no priv-esc, seccomp RuntimeDefault (S-11).
				SecurityContext: JoinSecurityContext()},
		}
		podSpec.Hostname = strings.ToLower(in.NetbiosName)
		podSpec.DNSPolicy = corev1.DNSNone
		podSpec.DNSConfig = &corev1.PodDNSConfig{Nameservers: []string{in.KDC}, Searches: []string{strings.ToLower(in.Realm)}}
	}

	podSpec.InitContainers = initContainers
	podSpec.Containers = []corev1.Container{{
		Name:  "radius",
		Image: in.Image,
		Env:   env,
		Ports: []corev1.ContainerPort{
			{Name: "auth", ContainerPort: 1812, Protocol: corev1.ProtocolUDP},
			{Name: "acct", ContainerPort: 1813, Protocol: corev1.ProtocolUDP},
		},
		VolumeMounts: mounts,
		SecurityContext: &corev1.SecurityContext{
			RunAsNonRoot:             new(true),
			RunAsUser:                new(int64(95)),
			RunAsGroup:               new(int64(95)),
			AllowPrivilegeEscalation: new(false),
			ReadOnlyRootFilesystem:   new(true),
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
		},
	}}
	podSpec.Volumes = volumes

	labels := RadiusLabels(sr)
	return &appsv1.Deployment{
		Name: sr.Name, Namespace: sr.Namespace, Labels: labels,
		Spec: appsv1.DeploymentSpec{
			Replicas: new(int32(1)),
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: podSpec},
		},
	}
}

func joinItems(userKey, passKey string) []corev1.KeyToPath {
	items := []corev1.KeyToPath{{Key: passKey, Path: "password"}}
	if userKey != "" {
		items = append(items, corev1.KeyToPath{Key: userKey, Path: "username"})
	}
	return items
}
