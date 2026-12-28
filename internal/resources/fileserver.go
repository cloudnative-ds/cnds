package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/agent"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

// FSDomain scopes a file server's object names: the Managed domain it references, or the external domain's
// NetBIOS (lower case) when it joins a domain run elsewhere.
func FSDomain(fs *sambav1.SambaFileServer) string {
	if fs.Spec.DomainRef != nil {
		return fs.Spec.DomainRef.Name
	}
	if fs.Spec.ExternalDomain != nil {
		return strings.ToLower(fs.Spec.ExternalDomain.NetbiosName)
	}
	return fs.Name
}

// FSName is the workload base name: <domain>-fs-<name>. The pod/PVC/Service/ConfigMap derive from it.
// Note: this is the Kubernetes object name, distinct from the member's AD computer name (fs.Name, ≤15 for
// NetBIOS), which stays the pod Hostname and is published in the status.
func FSName(fs *sambav1.SambaFileServer) string { return FSDomain(fs) + "-fs-" + fs.Name }

// File server object names.
func FSPodName(fs *sambav1.SambaFileServer) string       { return FSName(fs) + "-0" }
func FSConfigMapName(fs *sambav1.SambaFileServer) string { return FSName(fs) + "-config" }
func FSStatePVCName(fs *sambav1.SambaFileServer) string  { return FSName(fs) + "-state" }

// FSSharePVCName normalizes the SMB share name (free-form: case, spaces, $) into a valid object name and
// appends a short content hash so two shares cannot collide after normalization.
func FSSharePVCName(fs *sambav1.SambaFileServer, share string) string {
	return FSName(fs) + "-sh-" + shareSlug(share)
}

func shareSlug(share string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(share) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 20 {
		slug = strings.Trim(slug[:20], "-")
	}
	sum := sha256.Sum256([]byte(share))
	if slug == "" {
		return hex.EncodeToString(sum[:])[:8]
	}
	return slug + "-" + hex.EncodeToString(sum[:])[:6]
}

const fsSharesMount = "/srv"

// FSLabels identify the pods and Service of a file server.
func FSLabels(fs *sambav1.SambaFileServer) map[string]string {
	return map[string]string{
		LabelName: "samba-ad", LabelManagedBy: ManagedBy,
		"cnds.dev/fileserver": fs.Name, LabelRole: "fileserver",
		LabelDomain: FSDomain(fs),
	}
}

func FSProfile(fs *sambav1.SambaFileServer) string {
	if fs.Spec.Security.Profile == "" {
		return samba.ProfileHardened
	}
	return string(fs.Spec.Security.Profile)
}

// FSMemberConfig builds the smb.conf inputs for the file server.
func FSMemberConfig(fs *sambav1.SambaFileServer, realm, workgroup string) samba.MemberConf {
	m := samba.MemberConf{Realm: realm, Workgroup: workgroup, Profile: FSProfile(fs), Overrides: fs.Spec.Security.Overrides}
	for _, sh := range fs.Spec.Shares {
		m.Shares = append(m.Shares, samba.ShareConf{
			Name: sh.Name, Path: fsSharesMount + "/" + sh.Name,
			RWGroups: groupNames(sh.ReadWriteGroups), ROGroups: groupNames(sh.ReadOnlyGroups),
		})
	}
	return m
}

func groupNames(refs []sambav1.GroupRef) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.Name)
	}
	return out
}

// FSSharesJSON is the shares description read by the agent to apply NT ACLs.
func FSSharesJSON(fs *sambav1.SambaFileServer) string {
	shares := make([]agent.Share, 0, len(fs.Spec.Shares))
	for _, sh := range fs.Spec.Shares {
		shares = append(shares, agent.Share{
			Name: sh.Name, Path: fsSharesMount + "/" + sh.Name,
			ReadWriteGroups: groupNames(sh.ReadWriteGroups), ReadOnlyGroups: groupNames(sh.ReadOnlyGroups),
		})
	}
	b, _ := json.Marshal(shares)
	return string(b)
}

// FSConfigHash is the hash of the reloadable config (smb.conf + shares.json) the operator published. The
// member computes the same hash over its mounted files (agent.snapshotConfig) and reports it in its status,
// so the operator can tell a hot-reload has taken effect (ConfigApplied). Must stay byte-for-byte aligned
// with the agent: sha256(smb.conf || shares.json).
func FSConfigHash(smbConf, sharesJSON string) string {
	sum := sha256.Sum256(append([]byte(smbConf), []byte(sharesJSON)...))
	return hex.EncodeToString(sum[:])
}

// FSServiceAddress is the address clients use and that the member registers in DNS.
func FSServiceAddress(fs *sambav1.SambaFileServer, svc *corev1.Service) string {
	if fs.Spec.Network.DCAddressing == sambav1.AddressingLoadBalancer {
		for _, in := range svc.Status.LoadBalancer.Ingress {
			if in.IP != "" {
				return in.IP
			}
		}
		return ""
	}
	if svc.Spec.ClusterIP == "" || svc.Spec.ClusterIP == corev1.ClusterIPNone {
		return ""
	}
	return svc.Spec.ClusterIP
}

// FSRegisterFQDN is the member's AD name (its hostname in the realm).
func FSRegisterFQDN(fs *sambav1.SambaFileServer, realm string) string {
	return fs.Name + "." + strings.ToLower(realm)
}

// FSConfigMap holds smb.conf, member.json and shares.json.
func FSConfigMap(fs *sambav1.SambaFileServer, smbConf, realm, workgroup, registerIP, createComputer, seed string) *corev1.ConfigMap {
	member, _ := json.Marshal(agent.MemberConfig{Realm: realm, Workgroup: workgroup,
		RegisterFQDN: FSRegisterFQDN(fs, realm), RegisterIP: registerIP, JoinCreateComputer: createComputer, Seed: seed})
	return &corev1.ConfigMap{
		Name: FSConfigMapName(fs), Namespace: fs.Namespace, Labels: FSLabels(fs),
		Data: map[string]string{
			"smb.conf":    smbConf,
			"member.json": string(member),
			"shares.json": FSSharesJSON(fs),
		},
	}
}

// FSSharePVC is the volume of one share. Like a DC volume it carries the share's storage annotations (e.g. to
// select a provisioner pool); its reclaim policy is honoured at the file server's deletion, not here.
func FSSharePVC(fs *sambav1.SambaFileServer, sh sambav1.ShareSpec) *corev1.PersistentVolumeClaim {
	size := sh.Storage.Size
	if size.IsZero() {
		size = sambav1.DefaultShareSize
	}
	meta := metav1.ObjectMeta{Name: FSSharePVCName(fs, sh.Name), Namespace: fs.Namespace, Labels: FSLabels(fs)}
	if len(sh.Storage.Annotations) > 0 {
		meta.Annotations = maps.Clone(sh.Storage.Annotations)
	}
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: meta,
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			StorageClassName: sh.Storage.StorageClassName,
			Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: size}},
		},
	}
}

// FSService is the stable entry point clients use (and whose address is registered in DNS).
func FSService(fs *sambav1.SambaFileServer) *corev1.Service {
	svc := &corev1.Service{Name: FSName(fs), Namespace: fs.Namespace}
	MutateFSService(fs, svc)
	return svc
}

// MutateFSService sets the fields the operator owns on the file server Service.
func MutateFSService(fs *sambav1.SambaFileServer, svc *corev1.Service) {
	labels := map[string]string{}
	maps.Copy(labels, fs.Spec.Network.DCService.Labels)
	maps.Copy(labels, FSLabels(fs))
	svc.Labels = mergeOwned(svc.Labels, labels)
	svc.Annotations = mergeOwned(svc.Annotations, fs.Spec.Network.DCService.Annotations)
	svc.Spec.Selector = map[string]string{"cnds.dev/fileserver": fs.Name}
	svc.Spec.Ports = []corev1.ServicePort{{Name: "smb", Port: 445, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromInt32(445)}}
	if fs.Spec.Network.DCAddressing == sambav1.AddressingLoadBalancer {
		svc.Spec.Type = corev1.ServiceTypeLoadBalancer
		if svc.Spec.LoadBalancerClass == nil {
			svc.Spec.LoadBalancerClass = fs.Spec.Network.DCService.LoadBalancerClass
		}
	} else {
		svc.Spec.Type = corev1.ServiceTypeClusterIP
	}
}

// FSPodInputs are the values a file server pod depends on besides the SambaFileServer.
type FSPodInputs struct {
	Image      string // default file server image
	AgentImage string // operator image, which ships the agent
	// RestartConf is the part of the config whose change requires recreating the pod: the smb.conf [global]
	// section rendered WITHOUT share stanzas. Adding or removing a share is already caught by the PodSpec
	// (one volume/mount per share). A share's ACL change is NOT here — the agent hot-reloads it, so it must
	// not feed the spec-hash, or the pod would restart and drop SMB sessions (see member_reload.go).
	RestartConf string
	Nameservers []string // domain DNS (DC address, or external DCAddresses)
	Realm       string
	// Bootstrap marks the pod that joins the domain; it mounts the join Secret.
	Bootstrap   bool
	JoinSecret  string // Secret name holding join credentials (admin secret or externalDomain joinSecretRef)
	JoinUserKey string // key for the username (empty: default Administrator)
	JoinPassKey string // key for the password
}

// FSPod returns the file server pod.
func FSPod(fs *sambav1.SambaFileServer, in FSPodInputs) *corev1.Pod {
	image := fs.Spec.Image
	if image == "" {
		image = in.Image
	}
	env := []corev1.EnvVar{
		{Name: agent.RoleEnv, Value: agent.RoleFileServer},
		{Name: "POD_NAMESPACE", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"}}},
	}
	mounts := []corev1.VolumeMount{
		{Name: "state", MountPath: samba.StateDir},
		{Name: "config", MountPath: samba.ConfigDir, ReadOnly: true},
		{Name: "agent", MountPath: agentDir, ReadOnly: true},
	}
	volumes := []corev1.Volume{
		{Name: "state", PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: FSStatePVCName(fs)}},
		{Name: "config", ConfigMap: &corev1.ConfigMapVolumeSource{Name: FSConfigMapName(fs)}},
		{Name: "agent", EmptyDir: &corev1.EmptyDirVolumeSource{}},
	}
	for _, sh := range fs.Spec.Shares {
		// The K8s volume/mount NAME must be a DNS-1123 label, but an SMB share name may legitimately carry
		// spaces, uppercase or dots ("Projets RH"). Derive the name through shareSlug (Q-06) — the same slug
		// the share PVC already uses, so they stay consistent — while the MountPath keeps the real share name
		// (a path, matched by smb.conf).
		volName := "share-" + shareSlug(sh.Name)
		mounts = append(mounts, corev1.VolumeMount{Name: volName, MountPath: fsSharesMount + "/" + sh.Name})
		volumes = append(volumes, corev1.Volume{Name: volName,
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: FSSharePVCName(fs, sh.Name)}})
	}
	if in.Bootstrap && in.JoinSecret != "" {
		env = append(env, corev1.EnvVar{Name: agent.BootstrapEnv, Value: "provision"})
		items := []corev1.KeyToPath{{Key: in.JoinPassKey, Path: "password"}}
		if in.JoinUserKey != "" {
			items = append(items, corev1.KeyToPath{Key: in.JoinUserKey, Path: "username"})
		}
		mounts = append(mounts, corev1.VolumeMount{Name: "join", MountPath: "/etc/cnds/join", ReadOnly: true})
		// Mandatory mount (S-08): in Managed mode the operator only reaches here once JoinInfraReady, so the
		// Secret exists. A missing Secret must fail the pod, never let member.go silently fall back to the
		// Administrator default when the username file is absent.
		volumes = append(volumes, corev1.Volume{Name: "join", Secret: &corev1.SecretVolumeSource{
			SecretName: in.JoinSecret, Optional: new(false), DefaultMode: ptr.To[int32](0o400), Items: items}})
	}
	spec := corev1.PodSpec{
		Hostname:                     fs.Name,
		AutomountServiceAccountToken: new(false),
		EnableServiceLinks:           new(false),
		DNSPolicy:                    corev1.DNSNone,
		DNSConfig:                    &corev1.PodDNSConfig{Nameservers: in.Nameservers, Searches: []string{strings.ToLower(in.Realm)}},
		NodeSelector:                 fs.Spec.Scheduling.NodeSelector,
		Affinity:                     fs.Spec.Scheduling.Affinity,
		Tolerations:                  fs.Spec.Scheduling.Tolerations,
		PriorityClassName:            effectivePriorityClass(fs.Spec.Scheduling.PriorityClassName, PodTypeFileServer),
		RuntimeClassName:             effectiveRuntimeClass(fs.Spec.Scheduling.RuntimeClassName, PodTypeFileServer),
		SecurityContext:              &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
		Containers: []corev1.Container{{
			Name:    samba.DCContainer,
			Image:   image,
			Command: []string{AgentBinary, "run"},
			Env:     env,
			Ports: []corev1.ContainerPort{
				{Name: "smb", ContainerPort: 445, Protocol: corev1.ProtocolTCP},
				{Name: "agent", ContainerPort: agent.StatusPort, Protocol: corev1.ProtocolTCP},
			},
			Resources: effectiveResources(fs.Spec.Resources, PodTypeFileServer),
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: new(false),
				Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll},
					Add: []corev1.Capability{"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "NET_BIND_SERVICE", "KILL"}},
			},
			ReadinessProbe: &corev1.Probe{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(445)}, PeriodSeconds: 5, FailureThreshold: 3},
			VolumeMounts:   mounts,
		}},
		InitContainers: []corev1.Container{{
			Name: "install-agent", Image: in.AgentImage, Command: []string{"/agent", "install", AgentBinary},
			SecurityContext: &corev1.SecurityContext{AllowPrivilegeEscalation: new(false), RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532),
				Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}}},
			VolumeMounts: []corev1.VolumeMount{{Name: "agent", MountPath: agentDir}},
		}},
		Volumes: volumes,
	}
	pod := &corev1.Pod{Name: FSPodName(fs), Namespace: fs.Namespace, Labels: FSLabels(fs), Spec: spec}
	pod.Annotations = map[string]string{AnnotationSpecHash: hashOf(spec, in.RestartConf)}
	return pod
}

// FSStatePVC holds the member's secrets (machine account) so it does not rejoin on every restart.
func FSStatePVC(fs *sambav1.SambaFileServer) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{
		Name: FSStatePVCName(fs), Namespace: fs.Namespace, Labels: FSLabels(fs),
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: sambav1.DefaultShareSize}},
		},
	}
}

var _ = fmt.Sprintf
