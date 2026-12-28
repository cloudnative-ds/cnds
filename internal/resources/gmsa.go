package resources

import (
	"encoding/json"
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/agent"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

// GMSAProviderInputs are the values the keytab provider pod needs besides the SambaGMSA.
type GMSAProviderInputs struct {
	AgentImage  string // operator image (ships the agent)
	DCImage     string // DC image (samba tools: net, ldbsearch, kinit)
	Realm       string // upper-case realm
	Workgroup   string
	KDC         string // DC address (pod DNS nameserver)
	DCFQDN      string // DC dNSHostName to query (ldap://)
	DNSHost     string // gMSA dNSHostName (for the salt)
	Account     string // gMSA sAMAccountName (written into the keytab)
	GMSADN      string // gMSA DN
	OwnerUID    string // SambaGMSA UID (keytab Secret owner reference)
	OwnerName   string // SambaGMSA name
	JoinSecret  string
	JoinUserKey string
	JoinPassKey string
}

// GMSAName is the Kubernetes workload base name of the keytab provider: <domain>-gmsa-<name>.
func GMSAName(g *sambav1.SambaGMSA) string { return g.Spec.DomainRef.Name + "-gmsa-" + g.Name }

func gmsaLabels(g *sambav1.SambaGMSA) map[string]string {
	return map[string]string{"app.kubernetes.io/name": "samba-gmsa-keytab", "app.kubernetes.io/instance": g.Name,
		LabelDomain: g.Spec.DomainRef.Name}
}

// GMSAProviderSA/Role/Binding let the provider update only its keytab Secret.
func GMSAProviderSA(g *sambav1.SambaGMSA) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{Name: GMSAName(g), Namespace: g.Namespace, Labels: gmsaLabels(g)}
}

func GMSAProviderRole(g *sambav1.SambaGMSA) *rbacv1.Role {
	// The provider overwrites its keytab Secret by delete+create (never get/patch/update, which would return
	// the Secret content). "create" cannot be restricted by resourceName; "delete" is scoped to the one
	// Secret. This way the operator that grants this Role needs no Secret read either.
	return &rbacv1.Role{
		Name: GMSAName(g), Namespace: g.Namespace, Labels: gmsaLabels(g),
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create"}},
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"delete"}, ResourceNames: []string{g.KeytabSecretName()}},
		},
	}
}

func GMSAProviderBinding(g *sambav1.SambaGMSA) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		Name: GMSAName(g), Namespace: g.Namespace, Labels: gmsaLabels(g),
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: GMSAName(g)},
		Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: GMSAName(g), Namespace: g.Namespace}},
	}
}

// GMSAMemberConfigMap holds the member smb.conf, member.json and krb5.conf used by the join init container.
func GMSAMemberConfigMap(g *sambav1.SambaGMSA, in GMSAProviderInputs) *corev1.ConfigMap {
	member, _ := json.Marshal(agent.MemberConfig{Realm: in.Realm, Workgroup: in.Workgroup})
	var smb strings.Builder
	smb.WriteString("[global]\n")
	fmt.Fprintf(&smb, "\trealm = %s\n\tworkgroup = %s\n\tnetbios name = %s\n", in.Realm, in.Workgroup, g.ProviderNetbios())
	smb.WriteString("\tsecurity = ADS\n\tkerberos method = dedicated keytab\n")
	fmt.Fprintf(&smb, "\tdedicated keytab file = %s\n", agent.MemberKeytab)
	smb.WriteString("\tprivate dir = " + samba.StateDir + "/private\n\tstate directory = " + samba.StateDir +
		"\n\tcache directory = " + samba.StateDir + "\n\tlock directory = " + samba.StateDir + "\n\tdisable netbios = yes\n\tsmb ports = 445\n")
	krb5 := fmt.Sprintf("[libdefaults]\n\tdefault_realm = %s\n\tdns_lookup_kdc = false\n\tdns_lookup_realm = false\n\trdns = false\n[realms]\n\t%s = {\n\t\tkdc = %s\n\t}\n", in.Realm, in.Realm, in.KDC)
	return &corev1.ConfigMap{
		Name: GMSAName(g) + "-member", Namespace: g.Namespace, Labels: gmsaLabels(g),
		Data: map[string]string{"smb.conf": smb.String(), "member.json": string(member), "krb5.conf": krb5},
	}
}

// GMSAProviderDeployment joins the domain (viewer identity) and runs `agent gmsa-keytab` to keep the Secret.
func GMSAProviderDeployment(g *sambav1.SambaGMSA, in GMSAProviderInputs, joinSecret, joinUserKey, joinPassKey string) *appsv1.Deployment {
	labels := gmsaLabels(g)
	volumes := []corev1.Volume{
		{Name: "agent", EmptyDir: &corev1.EmptyDirVolumeSource{}},
		{Name: "state", EmptyDir: &corev1.EmptyDirVolumeSource{}},
		{Name: keytabName, EmptyDir: &corev1.EmptyDirVolumeSource{}},
		{Name: memberConfigName, ConfigMap: &corev1.ConfigMapVolumeSource{Name: GMSAName(g) + "-member"}},
		{Name: "join", Secret: &corev1.SecretVolumeSource{SecretName: joinSecret, DefaultMode: ptr.To[int32](0o400), Items: joinItems(joinUserKey, joinPassKey)}},
	}
	joinMounts := []corev1.VolumeMount{
		{Name: "agent", MountPath: agentDir, ReadOnly: true},
		{Name: "state", MountPath: samba.StateDir},
		{Name: memberConfigName, MountPath: samba.ConfigDir, ReadOnly: true},
		{Name: "join", MountPath: "/etc/cnds/join", ReadOnly: true},
		{Name: keytabName, MountPath: "/op/keytab"},
	}
	env := []corev1.EnvVar{
		{Name: agent.BootstrapEnv, Value: "provision"},
		// A file ccache: the container has no kernel keyring, so the default KEYRING:persistent:%{uid} fails.
		{Name: "KRB5CCNAME", Value: "/tmp/krb5cc"},
		{Name: "CNDS_GMSA_DN", Value: in.GMSADN},
		{Name: "CNDS_GMSA_REALM", Value: in.Realm},
		{Name: "CNDS_GMSA_DNSHOST", Value: in.DNSHost},
		{Name: "CNDS_GMSA_DC", Value: in.DCFQDN},
		{Name: "CNDS_GMSA_ACCOUNT", Value: in.Account},
		{Name: "CNDS_GMSA_SECRET", Value: g.KeytabSecretName()},
		{Name: "CNDS_GMSA_VIEWER_KT", Value: agent.MemberKeytab},
		{Name: "CNDS_GMSA_VIEWER", Value: g.ProviderAccount() + "@" + in.Realm},
		{Name: "CNDS_GMSA_REFRESH", Value: refreshOr(g)},
		{Name: "POD_NAMESPACE", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"}}},
		{Name: "CNDS_GMSA_UID", Value: in.OwnerUID},
		{Name: "CNDS_GMSA_OWNER", Value: in.OwnerName},
	}
	root := JoinSecurityContext() // S-11: root (secrets.tdb/keytab) but drop ALL caps bar the join's, no priv-esc, seccomp
	return &appsv1.Deployment{
		Name: GMSAName(g), Namespace: g.Namespace, Labels: labels,
		Spec: appsv1.DeploymentSpec{
			Replicas: new(int32(1)),
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					ServiceAccountName: GMSAName(g),
					EnableServiceLinks: new(false),
					Hostname:           strings.ToLower(g.ProviderNetbios()),
					DNSPolicy:          corev1.DNSNone,
					DNSConfig:          &corev1.PodDNSConfig{Nameservers: []string{in.KDC}, Searches: []string{strings.ToLower(in.Realm)}},
					NodeSelector:       g.Spec.Keytab.Scheduling.NodeSelector,
					Affinity:           g.Spec.Keytab.Scheduling.Affinity,
					Tolerations:        g.Spec.Keytab.Scheduling.Tolerations,
					PriorityClassName:  effectivePriorityClass(g.Spec.Keytab.Scheduling.PriorityClassName, PodTypeGMSA),
					RuntimeClassName:   effectiveRuntimeClass(g.Spec.Keytab.Scheduling.RuntimeClassName, PodTypeGMSA),
					SecurityContext:    &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
					InitContainers: []corev1.Container{
						{Name: "install-agent", Image: in.AgentImage, Command: []string{"/agent", "install", AgentBinary}, VolumeMounts: []corev1.VolumeMount{{Name: "agent", MountPath: agentDir}}, SecurityContext: root},
						{Name: "join", Image: in.DCImage, Command: []string{AgentBinary, "join"}, Env: []corev1.EnvVar{{Name: agent.BootstrapEnv, Value: "provision"}}, VolumeMounts: joinMounts, SecurityContext: root},
					},
					Containers: []corev1.Container{{
						Name: keytabName, Image: in.DCImage, Command: []string{AgentBinary, "gmsa-keytab"}, Env: env,
						VolumeMounts: []corev1.VolumeMount{
							{Name: "agent", MountPath: agentDir, ReadOnly: true},
							{Name: keytabName, MountPath: "/op/keytab", ReadOnly: true},
							{Name: memberConfigName, MountPath: "/etc/krb5.conf.d/cnds.conf", SubPath: "krb5.conf", ReadOnly: true},
							{Name: "state", MountPath: samba.StateDir},
						},
						SecurityContext: root,
					}},
					Volumes: volumes,
				},
			},
		},
	}
}

func refreshOr(g *sambav1.SambaGMSA) string {
	if g.Spec.Keytab != nil && g.Spec.Keytab.RefreshInterval != "" {
		return g.Spec.Keytab.RefreshInterval
	}
	return "1h"
}
