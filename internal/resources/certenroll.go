package resources

import (
	"crypto/sha256"
	"encoding/hex"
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
)

// CEPort is the HTTPS port the ces-server listens on.
const CEPort = 8443

// CEMetricsPort is the plain-HTTP port the ces-server exposes /metrics on (scraped by Prometheus without
// Kerberos or the CES TLS client-cert requirement).
const CEMetricsPort = 9100

// CEName is the Kubernetes workload base name of an enrollment server: <domain>-ces-<name>. The Deployment,
// Service and its mounted Secrets derive from it. The AD identity (SPN HTTP/<host>, the autoenroll GPO's
// PolicyServer id) stays keyed on the CR name (CEKerberosHostname, CEPolicyID), not this object name, and
// the directory sub-objects (SambaUser, SambaTrustedCA, SambaGroupPolicy) keep their <name>-* names.
func CEName(ce *sambav1.SambaCertEnrollment) string {
	return ce.Spec.DomainRef.Name + "-ces-" + ce.Name
}

// CETLSSecret is the Secret holding the enrollment server's own TLS cert (issued by cert-manager).
func CETLSSecret(ce *sambav1.SambaCertEnrollment) string { return CEName(ce) + "-tls" }

// CELabels identify a SambaCertEnrollment's resources.
func CELabels(ce *sambav1.SambaCertEnrollment) map[string]string {
	return map[string]string{
		LabelName: "cnds-pki", LabelManagedBy: ManagedBy,
		LabelDomain: ce.Spec.DomainRef.Name, "cnds.dev/cert-enrollment": ce.Name,
	}
}

// CEServiceDNS is the in-cluster DNS name of the enrollment Service.
func CEServiceDNS(ce *sambav1.SambaCertEnrollment) string {
	return fmt.Sprintf("%s.%s.svc", CEName(ce), ce.Namespace)
}

// CEEndpoints returns the advertised CEP and CES URLs. host is the externally-resolvable name clients use
// (the Kerberos FQDN for auth=kerberos, so the URL's SPN HTTP/<host> matches the registered one); empty
// falls back to the in-cluster Service DNS name.
func CEEndpoints(ce *sambav1.SambaCertEnrollment, host string) (cep, ces string) {
	if host == "" {
		host = CEServiceDNS(ce)
	}
	base := fmt.Sprintf("https://%s:%d", host, CEPort)
	return base + "/CEP/service.svc/CEP", base + "/CES/service.svc/CES"
}

// CECertificate is the cert-manager Certificate for the enrollment server's HTTPS endpoint. host, when set,
// is added as a SAN so clients reaching the external FQDN (Kerberos) get a valid certificate.
func CECertificate(ce *sambav1.SambaCertEnrollment, host string) *unstructured.Unstructured {
	issuer := ce.Spec.TLS.IssuerRef
	kind, group := issuer.Kind, issuer.Group
	if kind == "" {
		kind = "Issuer"
	}
	if group == "" {
		group = "cert-manager.io"
	}
	dns := CEServiceDNS(ce)
	names := []any{dns, ce.Name}
	if host != "" && host != dns {
		names = append(names, host)
	}
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": CertificateGVK.Group + "/" + CertificateGVK.Version,
		"kind":       CertificateGVK.Kind,
		"metadata":   map[string]any{"name": ce.Name + "-ces", "namespace": ce.Namespace},
		"spec": map[string]any{
			"secretName": CETLSSecret(ce),
			"commonName": dns,
			"dnsNames":   names,
			"issuerRef":  map[string]any{"name": issuer.Name, "kind": kind, "group": group},
			"privateKey": map[string]any{"algorithm": "RSA", "size": int64(2048), "rotationPolicy": "Always"},
			"usages":     []any{"server auth", "digital signature", "key encipherment"},
		},
	}}
	u.SetLabels(CELabels(ce))
	return u
}

// CEService exposes the enrollment endpoints.
func CEService(ce *sambav1.SambaCertEnrollment) *corev1.Service {
	t := ce.Spec.ServiceType
	if t == "" {
		t = corev1.ServiceTypeClusterIP
	}
	return &corev1.Service{
		Name: CEName(ce), Namespace: ce.Namespace, Labels: CELabels(ce),
		Spec: corev1.ServiceSpec{
			Type:     t,
			Selector: CELabels(ce),
			Ports:    []corev1.ServicePort{{Name: "https", Port: CEPort, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromInt32(CEPort)}},
		},
	}
}

// CEDeployment runs ces-server (from the operator image) for a SambaCertEnrollment. host is the externally
// advertised name (Kerberos FQDN), threaded into the advertised CES URI; empty uses the Service DNS name.
func CEDeployment(ce *sambav1.SambaCertEnrollment, image, host, kdcRole, kdcIssuer string) *appsv1.Deployment {
	tmpl := make([]string, 0, len(ce.Spec.Templates))
	for _, t := range ce.Spec.Templates {
		scope := t.Scope
		if scope == "" {
			scope = "machine"
		}
		spec := t.Name + "=" + t.Role + ":" + scope
		if t.IssuerRef != "" {
			spec += ":" + t.IssuerRef // dedicated signing issuer (e.g. logon CA); empty => OpenBao "default"
		}
		tmpl = append(tmpl, spec)
	}
	// initTmpl is what the one-shot provisioning init container ensures: tmpl PLUS, when the co-located domain
	// enables PKINIT on this same mount (kdcRole != ""), the KDC CEL role. The kdc role is deliberately NOT in
	// the runtime --templates below: the sign-only runtime token must never carry cel/sign/kdc, because a
	// kdc-signing capability is a KDC-impersonation primitive (hardening — see docs/cert-enrollment.md). The
	// KDC cert chains to the logon CA, so the kdc role signs with the logon-scope template's issuer.
	initTmpl := tmpl
	if kdcRole != "" {
		spec := "kdc=" + kdcRole + ":kdc"
		if kdcIssuer != "" {
			spec += ":" + kdcIssuer
		}
		initTmpl = append(append([]string{}, tmpl...), spec)
	}
	tokenKey := ce.Spec.OpenBao.TokenSecretRef.Key
	if tokenKey == "" {
		tokenKey = "token"
	}
	cepURL, cesURL := CEEndpoints(ce, host)
	_ = cepURL
	// cdpURL is the client-reachable CRL endpoint embedded in issued certs (and enabled for auto-rebuild on
	// the mount by the init container). Empty unless the operator set a client-reachable OpenBao address — the
	// in-cluster bao addr is not reachable by the enrolled machines, so without PublicAddress no distribution
	// point is embedded.
	cdpURL, ocspURL := "", ""
	if pa := strings.TrimRight(ce.Spec.OpenBao.PublicAddress, "/"); pa != "" {
		cdpURL = pa + "/v1/" + ce.Spec.OpenBao.Mount + "/crl"
		ocspURL = pa + "/v1/" + ce.Spec.OpenBao.Mount + "/ocsp"
	}
	args := []string{
		fmt.Sprintf("--addr=:%d", CEPort),
		"--tls-cert=/tls/tls.crt", "--tls-key=/tls/tls.key",
		"--bao-addr=" + ce.Spec.OpenBao.Address,
		"--bao-mount=" + ce.Spec.OpenBao.Mount,
		"--templates=" + strings.Join(tmpl, ","),
		"--auth=" + string(authOrDefault(ce)),
		"--ces-url=" + cesURL,
		"--policy-id=" + CEPolicyID(ce),                                        // response-level CEP policyID = the autoenroll GPO's PolicyServer id
		"--sign-path=cel/sign",                                                 // CEL roles add the MS cert-template extension → Windows autoenroll is idempotent (no re-enroll each cycle)
		fmt.Sprintf("--cert-validity-seconds=%d", ce.Spec.CertValiditySeconds), // 0 = ces-server default; same value feeds CEP + CEL
		fmt.Sprintf("--cert-renewal-seconds=%d", ce.Spec.CertRenewalSeconds),
		fmt.Sprintf("--metrics-addr=:%d", CEMetricsPort),
	}
	vols := []corev1.Volume{
		{Name: "tls", Secret: &corev1.SecretVolumeSource{SecretName: CETLSSecret(ce), DefaultMode: ptr.To[int32](0o440)}},
	}
	mounts := []corev1.VolumeMount{
		{Name: "tls", MountPath: "/tls", ReadOnly: true},
	}
	// Runtime OpenBao auth: a dedicated ServiceAccount logging in for a short-lived sign-scoped token
	// (kubernetesAuth — nothing long-lived at rest), or a static sign token mounted from a Secret.
	saName := ""
	if k8s := ce.Spec.OpenBao.KubernetesAuth; k8s != nil {
		path := k8s.Path
		if path == "" {
			path = "kubernetes"
		}
		saName = k8s.ServiceAccountName
		args = append(args,
			"--bao-auth=kubernetes",
			"--bao-k8s-role="+k8s.Role,
			"--bao-k8s-path="+path,
			"--bao-k8s-jwt-file=/var/run/secrets/openbao/token",
		)
		// Project the pod ServiceAccount token (short-lived, kubelet-rotated) for the login — not the static
		// OpenBao token; AutomountServiceAccountToken stays off (this projection is explicit and audience-scoped).
		vols = append(vols, corev1.Volume{Name: "sa-token", Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{
			ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token", ExpirationSeconds: ptr.To[int64](600), Audience: k8s.Audience},
		}}}})
		mounts = append(mounts, corev1.VolumeMount{Name: "sa-token", MountPath: "/var/run/secrets/openbao", ReadOnly: true})
	} else {
		args = append(args, "--bao-token-file=/bao/"+tokenKey)
		vols = append(vols, corev1.Volume{Name: "bao", Secret: &corev1.SecretVolumeSource{SecretName: ce.Spec.OpenBao.TokenSecretRef.Name, DefaultMode: ptr.To[int32](0o440)}})
		mounts = append(mounts, corev1.VolumeMount{Name: "bao", MountPath: "/bao", ReadOnly: true})
	}
	switch authOrDefault(ce) {
	case sambav1.CertAuthMTLS:
		if ce.Spec.ClientCASecretRef != nil {
			caKey := ce.Spec.ClientCAKey
			if caKey == "" {
				caKey = "ca.crt"
			}
			args = append(args, "--client-ca=/clientca/"+caKey)
			vols = append(vols, corev1.Volume{Name: "clientca", Secret: &corev1.SecretVolumeSource{SecretName: ce.Spec.ClientCASecretRef.Name, DefaultMode: ptr.To[int32](0o444)}})
			mounts = append(mounts, corev1.VolumeMount{Name: "clientca", MountPath: "/clientca", ReadOnly: true})
		}
	case sambav1.CertAuthKerberos:
		// The keytab Secret is filled by the DC agent (HTTP/<hostname> service keys).
		args = append(args, "--keytab=/krb/krb5.keytab")
		vols = append(vols, corev1.Volume{Name: "krb", Secret: &corev1.SecretVolumeSource{SecretName: CEKeytabSecret(ce), DefaultMode: ptr.To[int32](0o440)}})
		mounts = append(mounts, corev1.VolumeMount{Name: "krb", MountPath: "/krb", ReadOnly: true})
	}
	// When a provision token is given, a one-shot init container ensures the CEL issuance role for each
	// template before the server starts. It holds the privileged provision token (write on cel/roles/*); the
	// runtime container keeps only the sign-only token. The operator only references the Secret — kubelet
	// mounts it, so the operator never reads a token.
	var initContainers []corev1.Container
	if pr := ce.Spec.OpenBao.ProvisionTokenSecretRef; pr != nil {
		provKey := pr.Key
		if provKey == "" {
			provKey = "token"
		}
		vols = append(vols, corev1.Volume{Name: "provbao", Secret: &corev1.SecretVolumeSource{SecretName: pr.Name, DefaultMode: ptr.To[int32](0o440)}})
		initContainers = []corev1.Container{{
			Name: "ensure-cel-roles", Image: image, Command: []string{"/ces-server"},
			Args: []string{
				"--ensure-cel-roles",
				"--bao-addr=" + ce.Spec.OpenBao.Address,
				"--bao-mount=" + ce.Spec.OpenBao.Mount,
				"--bao-token-file=/provbao/" + provKey,
				"--templates=" + strings.Join(initTmpl, ","),
				"--cdp-url=" + cdpURL,                                                  // CRL distribution point baked into the roles + auto-rebuild on the mount
				"--ocsp-url=" + ocspURL,                                                // AIA / OCSP responder URL baked into the roles
				fmt.Sprintf("--cert-validity-seconds=%d", ce.Spec.CertValiditySeconds), // same validity as CEP (single source)
				fmt.Sprintf("--cert-renewal-seconds=%d", ce.Spec.CertRenewalSeconds),
			},
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: new(false), RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532),
				ReadOnlyRootFilesystem: new(true), Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
			},
			VolumeMounts: []corev1.VolumeMount{{Name: "provbao", MountPath: "/provbao", ReadOnly: true}},
		}}
	}

	return &appsv1.Deployment{
		Name: CEName(ce), Namespace: ce.Namespace, Labels: CELabels(ce),
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](1),
			Selector: &metav1.LabelSelector{MatchLabels: CELabels(ce)},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: CELabels(ce)},
				Spec: corev1.PodSpec{
					NodeSelector:                 ce.Spec.Scheduling.NodeSelector,
					Affinity:                     ce.Spec.Scheduling.Affinity,
					Tolerations:                  ce.Spec.Scheduling.Tolerations,
					PriorityClassName:            effectivePriorityClass(ce.Spec.Scheduling.PriorityClassName, PodTypeCES),
					RuntimeClassName:             effectiveRuntimeClass(ce.Spec.Scheduling.RuntimeClassName, PodTypeCES),
					ServiceAccountName:           saName, // dedicated SA for kubernetesAuth; "" = default (token mode)
					AutomountServiceAccountToken: new(false),
					SecurityContext:              &corev1.PodSecurityContext{RunAsNonRoot: new(true), FSGroup: ptr.To[int64](65532), SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
					InitContainers:               initContainers,
					Containers: []corev1.Container{{
						Name: "ces-server", Image: image, Command: []string{"/ces-server"}, Args: args,
						Ports:     []corev1.ContainerPort{{Name: "https", ContainerPort: CEPort, Protocol: corev1.ProtocolTCP}, {Name: "ces-metrics", ContainerPort: CEMetricsPort, Protocol: corev1.ProtocolTCP}},
						Resources: effectiveResources(corev1.ResourceRequirements{}, PodTypeCES),
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: new(false), RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532),
							ReadOnlyRootFilesystem: new(true), Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
						},
						ReadinessProbe: &corev1.Probe{HTTPGet: &corev1.HTTPGetAction{Path: "/health", Port: intstr.FromInt32(CEPort), Scheme: corev1.URISchemeHTTPS}, PeriodSeconds: 5},
						VolumeMounts:   mounts,
					}},
					Volumes: vols,
				},
			},
		},
	}
}

func authOrDefault(ce *sambav1.SambaCertEnrollment) sambav1.CertEnrollAuth {
	if ce.Spec.Auth == "" {
		return sambav1.CertAuthMTLS
	}
	return ce.Spec.Auth
}

// CEKeytabSecret is the Secret (filled by the DC agent) holding the HTTP/<hostname> keytab for auth=kerberos.
func CEKeytabSecret(ce *sambav1.SambaCertEnrollment) string { return CEName(ce) + "-krb-keytab" }

// CEServiceAccount is the pod ServiceAccount the runtime enrollment server runs as to log in to OpenBao
// (Kubernetes auth). The operator owns it so it is not a manual prerequisite; the OpenBao admin only binds
// its name to the auth role. The login token is projected explicitly by the pod, so automount stays off
// (the operator never reads that token).
func CEServiceAccount(ce *sambav1.SambaCertEnrollment, name string) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		Name: name, Namespace: ce.Namespace, Labels: CELabels(ce),
		AutomountServiceAccountToken: new(false),
	}
}

// CEKerberosHostname is the FQDN/SPN host for auth=kerberos: spec.kerberos.hostname, or <name>.<realm lower>.
func CEKerberosHostname(ce *sambav1.SambaCertEnrollment, realm string) string {
	if ce.Spec.Kerberos != nil && ce.Spec.Kerberos.Hostname != "" {
		return ce.Spec.Kerberos.Hostname
	}
	return ce.Name + "." + strings.ToLower(realm)
}

// CEPolicyID returns a stable GUID (string) identifying this enrollment policy, used both as the Windows
// PolicyServers subkey name and the registered PolicyID.
func CEPolicyID(ce *sambav1.SambaCertEnrollment) string {
	sum := sha256.Sum256([]byte(ce.Namespace + "/" + ce.Name))
	h := hex.EncodeToString(sum[:])
	return fmt.Sprintf("{%s-%s-%s-%s-%s}", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// ceAuthFlags maps the CES auth mode to the Windows PolicyServers AuthFlags bitmask
// (MS-CERSOD / CertificateEnrollmentPolicy): Kerberos=0x2, UsernamePassword=0x4, ClientCertificate(mtls)=0x8.
func ceAuthFlags(a sambav1.CertEnrollAuth) int {
	switch a {
	case sambav1.CertAuthKerberos:
		return 0x2
	case sambav1.CertAuthUsernamePassword:
		return 0x4
	default: // mtls
		return 0x8
	}
}

// CEAutoenrollPolicyJSON renders the registry policy entries (the SambaGroupPolicy ConfigMap content) that
// enable machine certificate autoenrollment and register this CEP endpoint as a Windows PolicyServer.
// NOTE: the exact Windows registry layout/flags are validated on a domain-joined Windows member.
func CEAutoenrollPolicyJSON(ce *sambav1.SambaCertEnrollment, host string) (string, error) {
	cep, _ := CEEndpoints(ce, host)
	pid := CEPolicyID(ce)
	af := ceAuthFlags(authOrDefault(ce))
	const crypto = `Software\Policies\Microsoft\Cryptography`
	ae := crypto + `\AutoEnrollment`
	ps := crypto + `\PolicyServers\` + pid
	// class MACHINE → computer autoenrollment; one PolicyServer per CEP endpoint.
	entries := []map[string]any{
		// AEPolicy=7: enroll + renew-expiring + update templates (machine autoenrollment on).
		{"keyname": ae, "valuename": "AEPolicy", "class": "MACHINE", "type": "REG_DWORD", "data": 7},
		{"keyname": ps, "valuename": "URL", "class": "MACHINE", "type": "REG_SZ", "data": cep},
		{"keyname": ps, "valuename": "PolicyID", "class": "MACHINE", "type": "REG_SZ", "data": pid},
		{"keyname": ps, "valuename": "FriendlyName", "class": "MACHINE", "type": "REG_SZ", "data": "CNDS (" + ce.Name + ")"},
		// cnds écrivait 0x10 (PsfAutoEnrollmentEnabled). La doc de dépannage DigiCert attend 0x14
		// (0x10 | 0x4 = PsfUseClientId) pour un CEP autoenroll — NON vérifié sur un vrai gpmc. Empiriquement
		// (client Windows DFL 2016, cert machine expiré ATYPIQUE : sans ext 21.7, 10h vs 2h annoncées),
		// l'autoenroll restait muet à 0x10 (event 64 seul, aucun fetch CEP) et a enrôlé à 0x14. Mécanisme
		// NON établi (0x10 marchait au 1er enrôlement) ; alignement empirique, renouvellement-en-fenêtre
		// pas encore prouvé. TODO: confirmer par A/B sur un cert normal (voir hack/mssntp-14757 notes).
		{"keyname": ps, "valuename": "Flags", "class": "MACHINE", "type": "REG_DWORD", "data": 0x14},
		{"keyname": ps, "valuename": "AuthFlags", "class": "MACHINE", "type": "REG_DWORD", "data": af},
		{"keyname": ps, "valuename": "Cost", "class": "MACHINE", "type": "REG_DWORD", "data": 0x7FFFFFFF},
	}
	// class USER → per-user autoenrollment. A user-subtype template (user/logon/logonsid/smime) is only
	// enrolled by the interactive per-user engine (UserTask), not the computer engine, so without a USER-class
	// PolicyServer the smime/user certs never autoenroll at all. It also carries CT_FLAG_PUBLISH_TO_DS to the
	// user context, so the engine self-publishes the smime cert to the enrollee's userCertificate. Same keynames
	// as MACHINE; the "class":"USER" selects the HKCU hive and the gPCUserExtensionNames CSE in the rendered GPO.
	hasUser := false
	for _, t := range ce.Spec.Templates {
		switch t.Scope {
		case "user", "logon", "logonsid", "smime":
			hasUser = true
		}
	}
	if hasUser {
		entries = append(entries,
			map[string]any{"keyname": ae, "valuename": "AEPolicy", "class": "USER", "type": "REG_DWORD", "data": 7},
			map[string]any{"keyname": ps, "valuename": "URL", "class": "USER", "type": "REG_SZ", "data": cep},
			map[string]any{"keyname": ps, "valuename": "PolicyID", "class": "USER", "type": "REG_SZ", "data": pid},
			map[string]any{"keyname": ps, "valuename": "FriendlyName", "class": "USER", "type": "REG_SZ", "data": "CNDS (" + ce.Name + ")"},
			map[string]any{"keyname": ps, "valuename": "Flags", "class": "USER", "type": "REG_DWORD", "data": 0x14},
			map[string]any{"keyname": ps, "valuename": "AuthFlags", "class": "USER", "type": "REG_DWORD", "data": af},
			map[string]any{"keyname": ps, "valuename": "Cost", "class": "USER", "type": "REG_DWORD", "data": 0x7FFFFFFF},
		)
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
