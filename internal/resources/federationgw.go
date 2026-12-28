package resources

import (
	"fmt"
	"maps"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// Federation gateway (roadmap V13): a managed LDAP->GSSAPI proxy the IdP federates through, so
// federation works against a Hardened domain. One Deployment runs slapd (search, SASL/GSSAPI on 389, bound
// to localhost) behind a small Go front (gateway/) that answers the IdP on 3389, relays search to slapd and
// validates user-password binds by Kerberos AS-REQ. These builders render the Deployment, Service and
// ConfigMap; the controller creates the local-credential Secret (create-once) and sets owner references.

const (
	// GWRole is the role label value for a federation gateway workload.
	GWRole = "fedgw"
	// GWSlapdPort is the localhost port slapd listens on inside the pod; the front relays to it.
	GWSlapdPort = 1389
	// GWFrontPort is the port the IdP connects to.
	GWFrontPort = 3389
	gwConfDir   = "/etc/ldapgw"
	gwKeytabDir = "/etc/ldapgw-kt"
	gwTLSDir    = "/etc/ldapgw-tls"
)

// GWName is the base name of the gateway workload: <domain>-fedgw-<federation>.
func GWName(fed *sambav1.SambaFederation, domain string) string {
	return domain + "-" + GWRole + "-" + fed.Name
}

// GWConfigMapName / GWBindSecretName derive from GWName.
func GWConfigMapName(fed *sambav1.SambaFederation, domain string) string {
	return GWName(fed, domain) + "-config"
}
func GWBindSecretName(fed *sambav1.SambaFederation, domain string) string {
	return GWName(fed, domain) + "-bind"
}

// GWTLSSecret is the cert-manager Secret holding the front's LDAPS certificate (S-02).
func GWTLSSecret(fed *sambav1.SambaFederation, domain string) string {
	return GWName(fed, domain) + "-tls"
}

// GWServiceDNS is the short in-cluster DNS name of the gateway Service (<name>.<ns>.svc).
func GWServiceDNS(fed *sambav1.SambaFederation, domain string) string {
	return GWName(fed, domain) + "." + fed.Namespace + ".svc"
}

// GWServiceFQDN is the fully-qualified cluster DNS name (<name>.<ns>.svc.cluster.local). Resolvers that do
// not append the cluster search domain (some non-glibc clients, e.g. FerrisKey's) need this form, so the
// gateway cert carries it as a SAN alongside the short name and the federation output advertises it.
func GWServiceFQDN(fed *sambav1.SambaFederation, domain string) string {
	return GWServiceDNS(fed, domain) + ".cluster.local"
}

// GWCertificate builds the cert-manager Certificate for the gateway front's LDAPS cert (S-02), mirroring
// the CES certificate: a server-auth cert for the service DNS, signed by the issuer the federation declares.
func GWCertificate(fed *sambav1.SambaFederation, domain string) *unstructured.Unstructured {
	issuer := fed.Spec.Gateway.TLS.IssuerRef
	kind, group := issuer.Kind, issuer.Group
	if kind == "" {
		kind = "Issuer"
	}
	if group == "" {
		group = "cert-manager.io"
	}
	dns := GWServiceDNS(fed, domain)
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": CertificateGVK.Group + "/" + CertificateGVK.Version,
		"kind":       CertificateGVK.Kind,
		"metadata":   map[string]any{"name": GWTLSSecret(fed, domain), "namespace": fed.Namespace},
		"spec": map[string]any{
			"secretName": GWTLSSecret(fed, domain),
			"commonName": dns,
			"dnsNames":   []any{dns, GWServiceFQDN(fed, domain)},
			"issuerRef":  map[string]any{"name": issuer.Name, "kind": kind, "group": group},
			"privateKey": map[string]any{"algorithm": "RSA", "size": int64(2048), "rotationPolicy": "Always"},
			"usages":     []any{"server auth", "digital signature", "key encipherment"},
		},
	}}
	u.SetLabels(GWLabels(fed, domain))
	return u
}

// GWLabels are the selector + ownership labels for gateway objects.
func GWLabels(fed *sambav1.SambaFederation, domain string) map[string]string {
	return map[string]string{
		LabelName:             "samba-ad",
		LabelManagedBy:        ManagedBy,
		LabelDomain:           domain,
		LabelRole:             GWRole,
		"cnds.dev/federation": fed.Name,
	}
}

// GWInputs are the domain-derived facts the gateway objects need.
type GWInputs struct {
	Image         string             // gateway image (ldap-proxy)
	Realm         string             // AD realm, e.g. CORP.CNDS.TEST
	BaseDN        string             // domain base DN (slapd suffix)
	UserBaseDN    string             // base under which user DNs are accepted for login
	DCFQDN        string             // a DC's dNSHostName — slapd upstream URI + SPN
	KDCs          []string           // all DC dNSHostNames — krb5 kdc list (failover, not just DC[0]) — S-07
	Nameservers   []string           // all DC addresses — DNS failover, not just DC[0] — S-07
	LocalBindDN   string             // DN the IdP binds as; also slapd rootdn
	BindSecret    string             // Secret holding the local bind password (key "password")
	TLSSecret     string             // cert-manager Secret with the front's LDAPS cert (tls.crt/tls.key) — S-02
	KeytabSecret  string             // SA keytab Secret (key krb5.keytab) with the account principal
	BindPrincipal string             // SA sAMAccountName (slapd kinit + AS-REQ anti-spoof account)
	VerifySPN     string             // an SPN of the account, for KDC anti-spoofing
	ServiceType   corev1.ServiceType // ClusterIP (default) or LoadBalancer
	Scheduling    *sambav1.SchedulingSpec
}

// gwSlapdConf renders slapd.conf with a __ROOTPW__ placeholder the entrypoint substitutes from the bind
// Secret at boot, so the password never lands in a ConfigMap.
func gwSlapdConf(in GWInputs) string {
	var b strings.Builder
	b.WriteString("include /etc/ldap/schema/core.schema\n")
	b.WriteString("include /etc/ldap/schema/cosine.schema\n")
	b.WriteString("include /etc/ldap/schema/inetorgperson.schema\n\n")
	b.WriteString("pidfile  /run/slapd/slapd.pid\nargsfile /run/slapd/slapd.args\n")
	b.WriteString("modulepath /usr/lib/ldap\nmoduleload back_ldap\n\n")
	b.WriteString("database ldap\n")
	fmt.Fprintf(&b, "suffix %q\n", in.BaseDN)
	fmt.Fprintf(&b, "uri \"ldap://%s:389\"\n", in.DCFQDN)
	fmt.Fprintf(&b, "rootdn %q\n", in.LocalBindDN)
	b.WriteString("rootpw __ROOTPW__\n")
	b.WriteString("idassert-bind bindmethod=sasl saslmech=gssapi mode=none flags=non-prescriptive\n")
	fmt.Fprintf(&b, "idassert-authzFrom \"dn.exact:%s\"\n", in.LocalBindDN)
	return b.String()
}

func gwKrb5Conf(realm string, kdcs []string) string {
	// S-07: pin the KDCs explicitly and disable SRV discovery, so an attacker who can answer DNS cannot
	// steer the gateway's AS-REQ to a rogue KDC. All DCs are listed (failover), not just DC[0].
	var b strings.Builder
	b.WriteString("[libdefaults]\n" +
		"    default_realm = " + realm + "\n" +
		"    dns_lookup_realm = false\n" +
		"    dns_lookup_kdc = false\n" +
		"    rdns = false\n" +
		"    dns_canonicalize_hostname = false\n" +
		"[realms]\n" +
		"    " + realm + " = {\n")
	for _, kdc := range kdcs {
		b.WriteString("        kdc = " + kdc + "\n")
	}
	b.WriteString("    }\n")
	return b.String()
}

// GWConfigMap builds the gateway ConfigMap (slapd.conf + krb5.conf).
func GWConfigMap(fed *sambav1.SambaFederation, domain string, in GWInputs) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		Name: GWConfigMapName(fed, domain), Namespace: fed.Namespace, Labels: GWLabels(fed, domain),
		Data: map[string]string{"slapd.conf": gwSlapdConf(in), "krb5.conf": gwKrb5Conf(in.Realm, in.KDCs)},
	}
}

// GWService builds the gateway Service (the address the IdP connects to on GWFrontPort).
func GWService(fed *sambav1.SambaFederation, domain string, in GWInputs) *corev1.Service {
	svc := &corev1.Service{Name: GWName(fed, domain), Namespace: fed.Namespace}
	MutateGWService(fed, domain, in, svc)
	return svc
}

// MutateGWService sets the Service fields (safe for CreateOrUpdate).
func MutateGWService(fed *sambav1.SambaFederation, domain string, in GWInputs, svc *corev1.Service) {
	if svc.Labels == nil {
		svc.Labels = map[string]string{}
	}
	maps.Copy(svc.Labels, GWLabels(fed, domain))
	st := in.ServiceType
	if st == "" {
		st = corev1.ServiceTypeClusterIP
	}
	svc.Spec.Type = st
	svc.Spec.Selector = GWLabels(fed, domain)
	svc.Spec.Ports = []corev1.ServicePort{{Name: "ldap", Port: GWFrontPort, TargetPort: intstr.FromInt32(GWFrontPort)}}
}

// GWDeployment builds the gateway Deployment (slapd + Go front).
func GWDeployment(fed *sambav1.SambaFederation, domain string, in GWInputs) *appsv1.Deployment {
	labels := GWLabels(fed, domain)
	sched := in.Scheduling
	if sched == nil {
		sched = &sambav1.SchedulingSpec{}
	}
	fromBind := func(key string) *corev1.EnvVarSource {
		return &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			Name: in.BindSecret, Key: key}}
	}
	env := []corev1.EnvVar{
		{Name: "BIND_PRINCIPAL", Value: in.BindPrincipal},
		{Name: "KRB5_KTNAME", Value: gwKeytabDir + "/krb5.keytab"},
		{Name: "KRB5_CONFIG", Value: gwConfDir + "/krb5.conf"},
		{Name: "GW_LISTEN", Value: fmt.Sprintf(":%d", GWFrontPort)},
		{Name: "GW_LOCAL_BIND_DN", Value: in.LocalBindDN},
		{Name: "GW_LOCAL_BIND_PASSWORD", ValueFrom: fromBind("password")},
		{Name: "GW_SLAPD_URL", Value: fmt.Sprintf("ldap://127.0.0.1:%d", GWSlapdPort)},
		{Name: "GW_SLAPD_BIND_DN", Value: in.LocalBindDN},
		{Name: "GW_SLAPD_BIND_PASSWORD", ValueFrom: fromBind("password")},
		{Name: "GW_USER_BASE_DN", Value: in.UserBaseDN},
		{Name: "GW_KRB_PRINCIPAL", Value: in.BindPrincipal},
		{Name: "GW_KRB_REALM", Value: in.Realm},
		{Name: "GW_KEYTAB", Value: gwKeytabDir + "/krb5.keytab"},
		{Name: "GW_KRB5_CONF", Value: gwConfDir + "/krb5.conf"},
		{Name: "GW_VERIFY_SPN", Value: in.VerifySPN},
		{Name: "GW_TLS_CERT", Value: gwTLSDir + "/tls.crt"},
		{Name: "GW_TLS_KEY", Value: gwTLSDir + "/tls.key"},
	}
	sec := &corev1.SecurityContext{
		AllowPrivilegeEscalation: new(false),
		RunAsNonRoot:             new(true),
		// The image's user is the distro's "openldap" (uid 100/gid 101); pin it numerically so the kubelet
		// can verify non-root (a named user alone fails runAsNonRoot admission).
		RunAsUser:    new(int64(100)),
		RunAsGroup:   new(int64(101)),
		Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
	}
	// A config-hash annotation rolls the pod when slapd.conf/krb5.conf or the derived facts change (a
	// ConfigMap edit alone does not restart a Deployment).
	hash := hashOf(gwSlapdConf(in), gwKrb5Conf(in.Realm, in.KDCs), env, in.Image)
	return &appsv1.Deployment{
		Name: GWName(fed, domain), Namespace: fed.Namespace, Labels: labels,
		Spec: appsv1.DeploymentSpec{
			Replicas: new(int32(1)),
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels, Annotations: map[string]string{AnnotationSpecHash: hash}},
				Spec: corev1.PodSpec{
					EnableServiceLinks:           new(false),
					AutomountServiceAccountToken: new(false),
					DNSPolicy:                    corev1.DNSNone,
					DNSConfig:                    &corev1.PodDNSConfig{Nameservers: in.Nameservers, Searches: []string{strings.ToLower(in.Realm)}},
					NodeSelector:                 sched.NodeSelector,
					Affinity:                     sched.Affinity,
					Tolerations:                  sched.Tolerations,
					PriorityClassName:            effectivePriorityClass(sched.PriorityClassName, PodTypeFederation),
					RuntimeClassName:             effectiveRuntimeClass(sched.RuntimeClassName, PodTypeFederation),
					SecurityContext:              &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}, FSGroup: new(int64(101))},
					Containers: []corev1.Container{{
						Name:            "gateway",
						Image:           in.Image,
						Env:             env,
						Ports:           []corev1.ContainerPort{{Name: "ldap", ContainerPort: GWFrontPort}},
						SecurityContext: sec,
						// Q-11: the front is PID 1, so its own death already restarts the container; slapd is an
						// unsupervised child. Readiness is the end-to-end check (a search relayed slapd -> Samba DC
						// over GSSAPI): it goes NotReady when the DC is unreachable or the ticket lapsed, so the IdP
						// stops being sent to a broken gateway. Liveness is LOCAL ONLY (a rootDSE search answered by
						// slapd's own frontend, under slapd's local rootdn — never proxied to the DC): it restarts
						// the pod only when slapd itself is dead/wedged, NOT when the upstream DC is briefly down
						// (a DC restart must not kill the gateway — restarting it cannot fix a DC outage, and the
						// entrypoint already renews the ticket from the keytab every 30 min).
						ReadinessProbe: gwHealthProbe(`"$GW_USER_BASE_DN"`, 10, 10, 3),
						LivenessProbe:  gwHealthProbe(`""`, 60, 20, 6),
						VolumeMounts: []corev1.VolumeMount{
							{Name: "conf", MountPath: gwConfDir, ReadOnly: true},
							{Name: keytabName, MountPath: gwKeytabDir, ReadOnly: true},
							{Name: "tls", MountPath: gwTLSDir, ReadOnly: true},
						},
					}},
					Volumes: []corev1.Volume{
						{Name: "conf", ConfigMap: &corev1.ConfigMapVolumeSource{Name: GWConfigMapName(fed, domain)}},
						{Name: keytabName, Secret: &corev1.SecretVolumeSource{SecretName: in.KeytabSecret, DefaultMode: ptr.To[int32](0o440)}},
						// Mandatory mount: a missing cert fails the pod (no cleartext fallback). cert-manager renews
						// it in place; the front reloads it each handshake (GetCertificate).
						{Name: "tls", Secret: &corev1.SecretVolumeSource{SecretName: in.TLSSecret, DefaultMode: ptr.To[int32](0o440)}},
					},
				},
			},
		},
	}
}

// gwHealthProbe searches slapd (127.0.0.1:1389) bound as slapd's LOCAL rootdn (env + the rootpw file the
// entrypoint writes). The search base decides what it exercises (Q-11):
//   - baseExpr "$GW_USER_BASE_DN" (readiness): the domain base, which slapd can only answer by binding
//     upstream to the Samba DC over GSSAPI — so it fails if slapd died, the DC is unreachable, or the ticket
//     lapsed. The gateway then goes NotReady (the IdP stops being sent to it) without being killed.
//   - baseExpr "" (liveness): the rootDSE, answered by slapd's own frontend WITHOUT any upstream call — so
//     it fails only when slapd itself is dead/wedged, and a transient DC outage never trips it.
//
// baseExpr is a shell token (already quoted) spliced into the command.
func gwHealthProbe(baseExpr string, initialDelay, period, failureThreshold int32) *corev1.Probe {
	return &corev1.Probe{
		Exec: &corev1.ExecAction{Command: []string{"sh", "-c",
			`ldapsearch -x -H ldap://127.0.0.1:1389 -D "$GW_SLAPD_BIND_DN" -y /run/slapd/rootpw -b ` + baseExpr + ` -s base "(objectclass=*)" dn >/dev/null 2>&1`}},
		InitialDelaySeconds: initialDelay, PeriodSeconds: period, TimeoutSeconds: 5, FailureThreshold: failureThreshold,
	}
}
