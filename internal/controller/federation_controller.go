package controller

import (
	"context"
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/metrics"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

// SambaFederationReconciler renders a SambaServiceAccount's output into an IdP federation configuration for a
// chosen target. It never deploys or configures the IdP and never reads a Secret:
// it derives the connection facts and references the service account's Secret(s) in what it renders. For CA
// trust it renders a trust-manager Bundle + a truststores fragment — it never patches the IdP.
type SambaFederationReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// LDAPProxyImage is the gateway image used when spec.gateway is enabled (empty disables the managed gateway).
	LDAPProxyImage string
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambafederations,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambafederations/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambafederations/finalizers,verbs=update
// +kubebuilder:rbac:groups=cnds.dev,resources=sambaserviceaccounts,verbs=get;list;watch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomains,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=create;delete
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete

func (r *SambaFederationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	fed := &sambav1.SambaFederation{}
	if err := r.Get(ctx, req.NamespacedName, fed); err != nil {
		if apierrors.IsNotFound(err) {
			metrics.ForgetComponent("federation", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	defer func() { metrics.RecordComponent("federation", fed.Namespace, fed.Name, fed.Status.Conditions) }()
	// Hibernation is reflected on the Hibernated condition in both directions here; when set, the managed
	// gateway (if any) is scaled to zero and the reconcile stops early just below — once the domain is
	// resolved, since the gateway name derives from it. The IdP output config is declarative, kept untouched.
	setHibernated(&fed.Status.Conditions, fed.Spec.Hibernation, fed.Generation)

	sa := &sambav1.SambaServiceAccount{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: fed.Namespace, Name: fed.Spec.ServiceAccountRef.Name}, sa); err != nil {
		return r.fedFail(ctx, fed, "ServiceAccountNotFound", fmt.Sprintf("resolving serviceAccountRef %q: %v", fed.Spec.ServiceAccountRef.Name, err))
	}
	dom := &sambav1.SambaDomain{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: fed.Namespace, Name: sa.Spec.DomainRef.Name}, dom); err != nil {
		return r.fedFail(ctx, fed, "DomainNotFound", fmt.Sprintf("resolving domain %q: %v", sa.Spec.DomainRef.Name, err))
	}

	if fed.Spec.Hibernation {
		return r.hibernateGateway(ctx, fed, dom)
	}

	url, _, bindDN, baseDN := connectionFacts(sa.Spec.SAMAccountName, dom.Spec.Realm, dom.Spec.Directory.RootOU, sa.Spec.LDAPURL)
	usersDN := fed.Spec.UsersDN
	if usersDN == "" {
		usersDN = baseDN
	}
	out := fed.Spec.Target.OutputName
	if out == "" {
		out = fed.Name + "-federation"
	}

	// Effective bind facts: by default the IdP binds directly to Samba with the service account; with a
	// managed gateway the IdP binds to the gateway with a local credential instead, and the gateway carries
	// the search over GSSAPI + validates user passwords by AS-REQ.
	pwSecretName, pwSecretKey := sa.Spec.SecretName, "bindPassword"
	viaGateway := false
	if gw := fed.Spec.Gateway; gw != nil && gw.Enabled {
		gwURL, gwBindDN, gwSecret, waitMsg, err := r.ensureGateway(ctx, fed, sa, dom, baseDN, usersDN)
		if err != nil {
			return r.fedFail(ctx, fed, "GatewayError", fmt.Sprintf("gateway: %v", err))
		}
		if waitMsg != "" {
			return r.fedFail(ctx, fed, "GatewayWaiting", waitMsg)
		}
		url, bindDN = gwURL, gwBindDN
		pwSecretName, pwSecretKey = gwSecret, "password"
		viaGateway = true
		fed.Status.GatewayRef = strings.TrimPrefix(gwURL, "ldaps://")
	} else {
		fed.Status.GatewayRef = ""
	}

	// Optional SSO DNS record: the IdP host (from the SPN) -> the IdP address. The one SSO link the IdP side
	// cannot provide; it lives under the AD zone so the operator owns it as a managed SambaDNSRecord.
	if k := fed.Spec.Kerberos; k != nil && k.DNSTarget != "" {
		host := kerberosHost(k.ServerPrincipal)
		zone := strings.ToLower(dom.Spec.Realm)
		if host != "" && strings.HasSuffix(host, "."+zone) {
			rec := &sambav1.SambaDNSRecord{Name: fed.Name + "-idp-a", Namespace: fed.Namespace}
			if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, rec, func() error {
				rec.Spec.DomainRef = sambav1.LocalRef{Name: sa.Spec.DomainRef.Name}
				rec.Spec.Name = strings.TrimSuffix(host, "."+zone)
				rec.Spec.Type = "A"
				rec.Spec.Data = []string{k.DNSTarget}
				return controllerutil.SetControllerReference(fed, rec, r.Scheme)
			}); err != nil {
				return r.fedFail(ctx, fed, "DNSError", fmt.Sprintf("idp dns record: %v", err))
			}
		}
	}

	switch fed.Spec.Target.Type {
	case "crossplane":
		data := map[string]string{"userfederation.yaml": renderCrossplaneUserFederation(fed, sa, dom, url, bindDN, usersDN, pwSecretName, pwSecretKey, viaGateway)}
		// Optional CA trust, render-only: a trust-manager Bundle (CA inLine) + the truststores
		// fragment, both as data keys. The operator writes nothing in the IdP's namespace and never patches
		// the Keycloak CR — the consumer applies these like the UserFederation.
		if ci := fed.Spec.CATrustInjection; ci != nil && ci.Enabled {
			bundle, fragment, err := r.renderCATrust(ctx, fed)
			if err != nil {
				return r.fedFail(ctx, fed, "CATrustError", fmt.Sprintf("ca-trust render: %v", err))
			}
			data["trust-bundle.yaml"] = bundle
			data["truststores-patch.yaml"] = fragment
		}
		cm := &corev1.ConfigMap{Name: out, Namespace: fed.Namespace}
		if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
			cm.Data = data
			return controllerutil.SetControllerReference(fed, cm, r.Scheme)
		}); err != nil {
			return r.fedFail(ctx, fed, "RenderError", fmt.Sprintf("crossplane configmap: %v", err))
		}
	case "secret":
		// Non-sensitive facts + pointers to the service account's credential Secrets (the operator never
		// copies the password; it has secrets create/delete only, so this is create-once).
		sec := &corev1.Secret{Name: out, Namespace: fed.Namespace}
		// With a gateway the IdP needs neither the AD bind password nor the keytab — only the local gateway
		// credential; login runs through the gateway's AS-REQ.
		keytab := keytabRef(sa)
		if viaGateway {
			keytab = ""
		}
		sec.Data = map[string][]byte{
			"url":            []byte(url),
			"bindDN":         []byte(bindDN),
			"usersDN":        []byte(usersDN),
			"realm":          []byte(dom.Spec.Realm),
			"bindUserAttr":   []byte("sAMAccountName"),
			"vendor":         []byte("ad"),
			"passwordSecret": []byte(pwSecretName + "#" + pwSecretKey),
			"keytabSecret":   []byte(keytab),
		}
		if err := controllerutil.SetControllerReference(fed, sec, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
		// Migration (Q-07): the operator cannot update a Secret (secrets create/delete only),
		// so when the recorded URL no longer matches, delete the stale Secret and recreate it. This covers an
		// existing ldap:// federation moving to ldaps:// under S-02: its ConnectionURL is empty (the field is
		// new) and empty != ldaps://, so the stale Secret is deleted and recreated. On a brand-new federation
		// the delete is a harmless NotFound. ConnectionURL (status) gates this to a single recreate per change.
		if fed.Status.ConnectionURL != url {
			// R-01: delete ONLY the Secret we created, by the UID recorded at creation — never by name alone
			// (out comes from spec.target.outputName and could name a Secret we do not own). Without a recorded
			// UID we never blind-delete; the create below is create-once, so a foreign Secret of that name is
			// left untouched rather than destroyed.
			if uid := fed.Status.ConnectionSecretUID; uid != "" {
				u := types.UID(uid)
				stale := &corev1.Secret{Name: out, Namespace: fed.Namespace}
				if err := r.Delete(ctx, stale, client.Preconditions{UID: &u}); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
					return r.fedFail(ctx, fed, "RenderError", fmt.Sprintf("federation secret migrate (delete): %v", err))
				}
			}
		}
		if err := r.Create(ctx, sec); err == nil {
			fed.Status.ConnectionSecretUID = string(sec.UID)
		} else if !apierrors.IsAlreadyExists(err) {
			return r.fedFail(ctx, fed, "RenderError", fmt.Sprintf("federation secret: %v", err))
		}
		fed.Status.ConnectionURL = url
	default:
		return r.fedFail(ctx, fed, "BadTarget", fmt.Sprintf("unknown target.type %q", fed.Spec.Target.Type))
	}

	fed.Status.OutputRef = out

	meta.SetStatusCondition(&fed.Status.Conditions, metav1.Condition{
		Type: sambav1.ConditionReady, Status: metav1.ConditionTrue, Reason: "Rendered",
		Message: "federation configuration rendered for target " + fed.Spec.Target.Type, ObservedGeneration: fed.Generation,
	})
	fed.Status.ObservedGeneration = fed.Generation
	if err := r.Status().Update(ctx, fed); err != nil {
		return statusResult(err) // Q-13: a conflict is a clean requeue, not a logged error
	}
	return ctrl.Result{}, nil
}

// hibernateGateway parks a federation: it scales the managed gateway Deployment (if any) to zero and stops.
// The gateway name derives from the resolved domain, so this runs once the domain is resolved — not inside
// ensureGateway, which bails before the replica count when the domain itself is hibernated (dependencies
// gone). State (Service, certificate, bind Secret, config) is kept; clearing spec.hibernation brings it back.
func (r *SambaFederationReconciler) hibernateGateway(ctx context.Context, fed *sambav1.SambaFederation, dom *sambav1.SambaDomain) (ctrl.Result, error) {
	if gw := fed.Spec.Gateway; gw != nil && gw.Enabled {
		dep := &appsv1.Deployment{}
		key := types.NamespacedName{Namespace: fed.Namespace, Name: resources.GWName(fed, dom.Name)}
		if err := r.Get(ctx, key, dep); err == nil {
			if dep.Spec.Replicas == nil || *dep.Spec.Replicas != 0 {
				zero := int32(0)
				dep.Spec.Replicas = &zero
				if err := r.Update(ctx, dep); err != nil {
					return ctrl.Result{}, fmt.Errorf("hibernate: scale gateway to zero: %w", err)
				}
			}
		} else if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
	}
	fed.Status.GatewayRef = ""
	meta.SetStatusCondition(&fed.Status.Conditions, metav1.Condition{
		Type: sambav1.ConditionReady, Status: metav1.ConditionFalse, Reason: "Hibernated",
		Message: "spec.hibernation is set: federation gateway scaled to zero", ObservedGeneration: fed.Generation,
	})
	fed.Status.ObservedGeneration = fed.Generation
	if err := r.Status().Update(ctx, fed); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *SambaFederationReconciler) fedFail(ctx context.Context, fed *sambav1.SambaFederation, reason, msg string) (ctrl.Result, error) {
	meta.SetStatusCondition(&fed.Status.Conditions, metav1.Condition{
		Type: sambav1.ConditionReady, Status: metav1.ConditionFalse, Reason: reason, Message: msg, ObservedGeneration: fed.Generation,
	})
	fed.Status.ObservedGeneration = fed.Generation
	_ = r.Status().Update(ctx, fed)
	return ctrl.Result{RequeueAfter: shortWait}, nil
}

// renderCATrust reads the domain CA from a ConfigMap in the SambaFederation's own namespace (public material,
// never a Secret) and returns a trust-manager Bundle (CA inLine) plus the Keycloak
// spec.truststores fragment to add. It writes nothing outside the SambaFederation's own output and never
// touches the IdP's namespace or CR — the consumer applies both via trust-manager / GitOps.
func (r *SambaFederationReconciler) renderCATrust(ctx context.Context, fed *sambav1.SambaFederation) (string, string, error) {
	ci := fed.Spec.CATrustInjection
	key := ci.CABundleConfigMap.Key
	if key == "" {
		key = "ca.crt"
	}
	src := &corev1.ConfigMap{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: fed.Namespace, Name: ci.CABundleConfigMap.Name}, src); err != nil {
		return "", "", fmt.Errorf("reading CA configmap %q in %s: %w", ci.CABundleConfigMap.Name, fed.Namespace, err)
	}
	ca := src.Data[key]
	if ca == "" {
		return "", "", fmt.Errorf("CA configmap %q has no key %q", ci.CABundleConfigMap.Name, key)
	}
	name := "samba-" + fed.Name + "-dc-ca"
	entry := "samba-" + fed.Name
	// trust-manager Bundle: CA inLine (the only source that needs no cross-namespace read), targeting a
	// Secret in the Keycloak namespace (the Keycloak operator's truststore wants a Secret). trust-manager
	// writes the Secret; cnds does not.
	var b strings.Builder
	fmt.Fprintf(&b, "apiVersion: trust.cert-manager.io/v1alpha1\nkind: Bundle\nmetadata:\n  name: %s\nspec:\n  sources:\n    - inLine: |\n", name)
	for line := range strings.SplitSeq(strings.TrimRight(ca, "\n"), "\n") {
		fmt.Fprintf(&b, "        %s\n", line)
	}
	fmt.Fprintf(&b, "  target:\n    secret:\n      key: ca.pem\n    namespaceSelector:\n      matchLabels:\n        kubernetes.io/metadata.name: %s\n", ci.KeycloakRef.Namespace)
	fragment := fmt.Sprintf("# Add to Keycloak CR %q (namespace %s), spec.truststores:\nspec:\n  truststores:\n    %s:\n      secret:\n        name: %s\n", ci.KeycloakRef.Name, ci.KeycloakRef.Namespace, entry, name)
	return b.String(), fragment, nil
}

func keytabRef(sa *sambav1.SambaServiceAccount) string {
	if sa.Spec.KeytabSecretName == "" {
		return ""
	}
	return sa.Spec.KeytabSecretName + "#krb5.keytab"
}

// kerberosHost extracts the host of a service principal (HTTP/sso.corp.test[@REALM] -> sso.corp.test).
func kerberosHost(spn string) string {
	s := spn
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[:i]
	}
	return s
}

// renderCrossplaneUserFederation renders a crossplane-contrib provider-keycloak LDAP UserFederation CR (plus
// the Kerberos half when configured). The bind password is referenced, never embedded: Crossplane reads the
// service account's Secret to configure Keycloak.
func renderCrossplaneUserFederation(fed *sambav1.SambaFederation, sa *sambav1.SambaServiceAccount, dom *sambav1.SambaDomain, url, bindDN, usersDN, pwSecretName, pwSecretKey string, viaGateway bool) string {
	t := fed.Spec.Target
	group := "ldap.keycloak.crossplane.io"
	if t.Namespaced {
		group = "ldap.keycloak.m.crossplane.io"
	}
	crNS := valOr(t.OutputNamespace, fed.Namespace)
	var b strings.Builder
	fmt.Fprintf(&b, "apiVersion: %s/v1alpha1\nkind: UserFederation\nmetadata:\n  name: %s\n", group, fed.Name)
	if t.Namespaced {
		// Namespaced model: the CR carries a namespace and the bind Secret has no namespace field, so the
		// Secret must live in crNS (co-located with the CR).
		fmt.Fprintf(&b, "  namespace: %s\n", crNS)
	}
	fmt.Fprintf(&b, "spec:\n  forProvider:\n")
	fmt.Fprintf(&b, "    realmId: %s\n    name: samba-ad\n    enabled: true\n    vendor: ad\n", valOr(fed.Spec.Realm, "master"))
	fmt.Fprintf(&b, "    connectionUrl: %q\n    bindDn: %q\n", url, bindDN)
	if t.Namespaced {
		if crNS != sa.Namespace {
			fmt.Fprintf(&b, "    # NB: co-locate Secret %q (currently in ns %q) into ns %q — the namespaced model has no namespace field here\n", pwSecretName, sa.Namespace, crNS)
		}
		fmt.Fprintf(&b, "    bindCredentialSecretRef:\n      name: %s\n      key: %s\n", pwSecretName, pwSecretKey)
	} else {
		fmt.Fprintf(&b, "    bindCredentialSecretRef:\n      name: %s\n      namespace: %s\n      key: %s\n", pwSecretName, sa.Namespace, pwSecretKey)
	}
	fmt.Fprintf(&b, "    usersDn: %q\n    usernameLdapAttribute: sAMAccountName\n    rdnLdapAttribute: cn\n    uuidLdapAttribute: objectGUID\n", usersDN)
	fmt.Fprintf(&b, "    userObjectClasses: [person, organizationalPerson, user]\n    editMode: READ_ONLY\n    searchScope: \"2\"\n")
	if k := fed.Spec.Kerberos; k != nil && sa.Spec.KeytabSecretName != "" && !viaGateway {
		// Keycloak reads the keytab from a file path, so the admin mounts the service account's keytab Secret
		// (%s, key krb5.keytab) into Keycloak at this path — the one field that is a deployment, not a value.
		// Mount Secret %q (key krb5.keytab) into Keycloak at keyTab below. The kerberos block's presence is
		// "Allow Kerberos authentication" (SPNEGO SSO); useKerberosForPasswordAuthentication=true also makes
		// typed-password logins validate against the KDC instead of an LDAP simple bind — so under a hardened
		// DC (ntlm auth disabled) only the service bind still needs simple bind.
		fmt.Fprintf(&b, "    # Kerberos: mount Secret %q (key krb5.keytab) into Keycloak at keyTab below\n", sa.Spec.KeytabSecretName)
		fmt.Fprintf(&b, "    kerberos:\n      - kerberosRealm: %s\n        serverPrincipal: %q\n        keyTab: /opt/keycloak/conf/kerberos/krb5.keytab\n        useKerberosForPasswordAuthentication: true\n", dom.Spec.Realm, k.ServerPrincipal)
	}
	fmt.Fprintf(&b, "  providerConfigRef:\n    name: %s\n", valOr(t.ProviderConfigRef, "default"))
	if t.Namespaced && t.ProviderConfigKind != "" {
		fmt.Fprintf(&b, "    kind: %s\n", t.ProviderConfigKind)
	}
	return b.String()
}

func valOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func gwScheduling(fed *sambav1.SambaFederation) *sambav1.SchedulingSpec {
	if fed.Spec.Gateway != nil {
		return fed.Spec.Gateway.Scheduling
	}
	return nil
}

// ensureGateway renders the managed LDAP->GSSAPI gateway (ConfigMap, Service, Deployment) and creates the
// local bind-credential Secret (create-once). It returns the in-cluster URL the IdP binds to, the local
// bind DN, and the bind Secret name; a non-empty waitMsg means the domain is not ready yet.
func (r *SambaFederationReconciler) ensureGateway(ctx context.Context, fed *sambav1.SambaFederation, sa *sambav1.SambaServiceAccount, dom *sambav1.SambaDomain, baseDN, usersDN string) (url, bindDN, bindSecret, waitMsg string, err error) {
	image := r.LDAPProxyImage
	if g := fed.Spec.Gateway; g != nil && g.Image != "" {
		image = g.Image
	}
	if image == "" {
		return "", "", "", "", fmt.Errorf("no gateway image configured (set CNDS_LDAP_PROXY_IMAGE or spec.gateway.image)")
	}
	if sa.Spec.KeytabSecretName == "" {
		return "", "", "", "", fmt.Errorf("service account %q must set keytabSecretName for a gateway", sa.Name)
	}
	if len(sa.Spec.ServicePrincipalNames) == 0 {
		return "", "", "", "", fmt.Errorf("service account %q must declare a gateway SPN in servicePrincipalNames", sa.Name)
	}
	if fed.Spec.Gateway == nil || fed.Spec.Gateway.TLS == nil || fed.Spec.Gateway.TLS.IssuerRef.Name == "" {
		return "", "", "", "", fmt.Errorf("gateway requires spec.gateway.tls.issuerRef: the front serves LDAPS only (S-02)")
	}
	if !meta.IsStatusConditionTrue(dom.Status.Conditions, sambav1.ConditionReady) || len(dom.Status.DomainControllers) == 0 {
		return "", "", "", fmt.Sprintf("domain %q not ready", dom.Name), nil
	}
	dc := dom.Status.DomainControllers[0]
	// S-07: list every DC for DNS and the KDC, not just DC[0], so the gateway survives the loss of one DC.
	var kdcs, nameservers []string
	for _, d := range dom.Status.DomainControllers {
		if d.Hostname != "" {
			kdcs = append(kdcs, d.Hostname)
		}
		if d.Address != "" {
			nameservers = append(nameservers, d.Address)
		}
	}
	if dc.Hostname == "" || dc.Address == "" {
		return "", "", "", fmt.Sprintf("domain %q has no DC hostname/address yet", dom.Name), nil
	}

	domain := dom.Name
	localBindDN := "cn=" + fed.Name + "-gw," + baseDN
	bindSecret = resources.GWBindSecretName(fed, domain)

	// Local bind credential: create-once, operator-owned (secrets create/delete only).
	pw, perr := generatePassword(24)
	if perr != nil {
		return "", "", "", "", perr
	}
	bs := &corev1.Secret{Name: bindSecret, Namespace: fed.Namespace, Labels: resources.GWLabels(fed, domain)}
	bs.Data = map[string][]byte{"password": []byte(pw)}
	if e := controllerutil.SetControllerReference(fed, bs, r.Scheme); e != nil {
		return "", "", "", "", e
	}
	if e := r.Create(ctx, bs); e != nil && !apierrors.IsAlreadyExists(e) {
		return "", "", "", "", fmt.Errorf("gateway bind secret: %w", e)
	}

	st := corev1.ServiceTypeClusterIP
	if g := fed.Spec.Gateway; g != nil && g.ServiceType != "" {
		st = corev1.ServiceType(g.ServiceType)
	}
	in := resources.GWInputs{
		Image: image, Realm: dom.Spec.Realm, BaseDN: baseDN, UserBaseDN: usersDN,
		DCFQDN: dc.Hostname, KDCs: kdcs, Nameservers: nameservers,
		LocalBindDN: localBindDN, BindSecret: bindSecret, KeytabSecret: sa.Spec.KeytabSecretName,
		TLSSecret:     resources.GWTLSSecret(fed, domain),
		BindPrincipal: sa.Spec.SAMAccountName, VerifySPN: sa.Spec.ServicePrincipalNames[0],
		ServiceType: st, Scheduling: gwScheduling(fed),
	}

	// Front LDAPS certificate (S-02): a cert-manager Certificate for the gateway's service DNS, signed by the
	// issuer the federation declares. The Deployment mounts its Secret mandatorily, so the pod waits until
	// cert-manager has issued it — there is no cleartext fallback.
	want := resources.GWCertificate(fed, domain)
	cur := &unstructured.Unstructured{}
	cur.SetGroupVersionKind(want.GroupVersionKind())
	cur.SetName(want.GetName())
	cur.SetNamespace(want.GetNamespace())
	if _, e := controllerutil.CreateOrUpdate(ctx, r.Client, cur, func() error {
		cur.SetLabels(want.GetLabels())
		cur.Object["spec"] = want.Object["spec"]
		return controllerutil.SetControllerReference(fed, cur, r.Scheme)
	}); e != nil {
		return "", "", "", "", fmt.Errorf("gateway certificate: %w", e)
	}

	cm := &corev1.ConfigMap{Name: resources.GWConfigMapName(fed, domain), Namespace: fed.Namespace}
	if _, e := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		built := resources.GWConfigMap(fed, domain, in)
		cm.Labels, cm.Data = built.Labels, built.Data
		return controllerutil.SetControllerReference(fed, cm, r.Scheme)
	}); e != nil {
		return "", "", "", "", fmt.Errorf("gateway configmap: %w", e)
	}
	svc := &corev1.Service{Name: resources.GWName(fed, domain), Namespace: fed.Namespace}
	if _, e := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
		resources.MutateGWService(fed, domain, in, svc)
		return controllerutil.SetControllerReference(fed, svc, r.Scheme)
	}); e != nil {
		return "", "", "", "", fmt.Errorf("gateway service: %w", e)
	}
	dep := &appsv1.Deployment{Name: resources.GWName(fed, domain), Namespace: fed.Namespace}
	if _, e := controllerutil.CreateOrUpdate(ctx, r.Client, dep, func() error {
		built := resources.GWDeployment(fed, domain, in)
		dep.Labels, dep.Spec = built.Labels, built.Spec
		dep.Spec.Replicas = hibReplicas(fed.Spec.Hibernation, dep.Spec.Replicas)
		return controllerutil.SetControllerReference(fed, dep, r.Scheme)
	}); e != nil {
		return "", "", "", "", fmt.Errorf("gateway deployment: %w", e)
	}

	// Advertise the fully-qualified cluster name: it resolves from any namespace AND from clients whose
	// resolver does not append the cluster search domain, and it is a SAN on the gateway cert.
	url = fmt.Sprintf("ldaps://%s:%d", resources.GWServiceFQDN(fed, domain), resources.GWFrontPort)
	return url, localBindDN, bindSecret, "", nil
}

func (r *SambaFederationReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// No Owns(&corev1.Secret{}): the operator holds secrets create/delete only, never list/watch (0013).
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaFederation{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&corev1.Service{}).
		Owns(&appsv1.Deployment{}).
		Owns(&sambav1.SambaDNSRecord{}).
		Complete(r)
}
