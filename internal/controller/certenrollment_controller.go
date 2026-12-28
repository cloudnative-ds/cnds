package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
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
	"github.com/cloudnative-ds/cnds/internal/ces/openbao"
	"github.com/cloudnative-ds/cnds/internal/metrics"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

// SambaCertEnrollmentReconciler deploys the ces-server (MS-XCEP/MS-WSTEP) that replaces AD CS
// autoenrollment, backed by an existing OpenBao PKI.
type SambaCertEnrollmentReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	Image  string // operator image, which ships /ces-server
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambacertenrollments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambacertenrollments/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambatrustedcas,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambagrouppolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambausers;sambadnsrecords,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomains,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch;delete

func (r *SambaCertEnrollmentReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ce := &sambav1.SambaCertEnrollment{}
	if err := r.Get(ctx, req.NamespacedName, ce); err != nil {
		if apierrors.IsNotFound(err) {
			metrics.ForgetComponent("certenrollment", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !ce.DeletionTimestamp.IsZero() {
		metrics.ForgetComponent("certenrollment", ce.Namespace, ce.Name)
		return ctrl.Result{}, nil // child resources are owner-referenced and garbage-collected
	}
	defer func() { metrics.RecordComponent("certenrollment", ce.Namespace, ce.Name, ce.Status.Conditions) }()
	before := ce.Status.DeepCopy()
	res, err := r.reconcile(ctx, ce)
	ce.Status.ObservedGeneration = ce.Generation
	if !equality.Semantic.DeepEqual(before, &ce.Status) {
		if uerr := r.Status().Update(ctx, ce); uerr != nil {
			return statusResult(uerr) // Q-13: a conflict is a clean requeue, not a logged error
		}
	}
	return res, err
}

func (r *SambaCertEnrollmentReconciler) reconcile(ctx context.Context, ce *sambav1.SambaCertEnrollment) (ctrl.Result, error) {
	// Only mtls is implemented today; the enum reserves kerberos/usernamePassword for later.
	auth := ce.Spec.Auth
	if auth == "" {
		auth = sambav1.CertAuthMTLS
	}
	switch auth {
	case sambav1.CertAuthMTLS:
		if ce.Spec.ClientCASecretRef == nil {
			r.notReady(ce, "ClientCARequired", "spec.clientCASecretRef is required for mtls")
			return ctrl.Result{}, nil
		}
	case sambav1.CertAuthKerberos:
		// Provisioning (service account, SPN, keytab, DNS) is handled in reconcileKerberos below.
	default:
		r.notReady(ce, "AuthModeUnsupported", fmt.Sprintf("auth %q is not implemented (mtls, kerberos)", auth))
		return ctrl.Result{}, nil
	}

	// External host clients reach the endpoints at. For kerberos it must be the FQDN that carries the SPN
	// (so the URL's HTTP/<host> matches the keytab), which the autoenroll GPO, the advertised CES URI and the
	// TLS SANs all use. Otherwise the in-cluster Service DNS name.
	host := ""
	// When the co-located domain enables PKINIT on this same OpenBao mount, the CES provisioning init also
	// ensures the KDC CEL role: the DC's enroll-kdc init holds only a sign-only token and cannot create it.
	// The KDC cert chains to the logon CA, so the kdc role signs with the logon-scope template's issuer.
	kdcRole, kdcIssuer := "", ""
	if auth == sambav1.CertAuthKerberos {
		dom := &sambav1.SambaDomain{}
		if err := r.Get(ctx, types.NamespacedName{Namespace: ce.Namespace, Name: ce.Spec.DomainRef.Name}, dom); err != nil {
			r.notReady(ce, "DomainNotFound", fmt.Sprintf("resolving domain %q: %v", ce.Spec.DomainRef.Name, err))
			return ctrl.Result{RequeueAfter: shortWait}, nil
		}
		host = resources.CEKerberosHostname(ce, dom.Spec.Realm)
		if p := dom.Spec.PKINIT; p != nil && p.Enabled && p.CAIssuance != nil && p.CAIssuance.Mount == ce.Spec.OpenBao.Mount {
			if kdcRole = p.CAIssuance.Role; kdcRole == "" {
				kdcRole = "kdc"
			}
			for _, t := range ce.Spec.Templates {
				if t.Scope == "logon" || t.Scope == "logonsid" {
					kdcIssuer = t.IssuerRef
					break
				}
			}
		}
	}
	ce.Status.CEPEndpoint, ce.Status.CESEndpoint = resources.CEEndpoints(ce, host)
	ce.Status.CEPolicyID = resources.CEPolicyID(ce) // stable id a UI autoenroll-GPO bridge reads instead of re-deriving

	// cert-manager Certificate for the server's HTTPS endpoint.
	want := resources.CECertificate(ce, host)
	cur := &unstructured.Unstructured{}
	cur.SetGroupVersionKind(want.GroupVersionKind())
	cur.SetName(want.GetName())
	cur.SetNamespace(want.GetNamespace())
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cur, func() error {
		cur.SetLabels(want.GetLabels())
		cur.Object["spec"] = want.Object["spec"]
		return controllerutil.SetControllerReference(ce, cur, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("certificate: %w", err)
	}

	svc := &corev1.Service{Name: resources.CEName(ce), Namespace: ce.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
		want := resources.CEService(ce)
		svc.Labels = want.Labels
		svc.Spec.Type = want.Spec.Type
		svc.Spec.Selector = want.Spec.Selector
		svc.Spec.Ports = want.Spec.Ports
		return controllerutil.SetControllerReference(ce, svc, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("service: %w", err)
	}

	// The runtime server logs in to OpenBao with its pod ServiceAccount (Kubernetes auth). Create that SA
	// (owned by the CES) so it is not a manual prerequisite; the OpenBao admin only binds its name to the
	// auth role. The operator never reads the projected login token.
	if ka := ce.Spec.OpenBao.KubernetesAuth; ka != nil && ka.ServiceAccountName != "" {
		sa := &corev1.ServiceAccount{Name: ka.ServiceAccountName, Namespace: ce.Namespace}
		if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, sa, func() error {
			want := resources.CEServiceAccount(ce, ka.ServiceAccountName)
			sa.Labels = want.Labels
			sa.AutomountServiceAccountToken = want.AutomountServiceAccountToken
			return controllerutil.SetControllerReference(ce, sa, r.Scheme)
		}); err != nil {
			return ctrl.Result{}, fmt.Errorf("serviceaccount: %w", err)
		}
	}

	dep := &appsv1.Deployment{Name: resources.CEName(ce), Namespace: ce.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, dep, func() error {
		want := resources.CEDeployment(ce, r.Image, host, kdcRole, kdcIssuer)
		dep.Labels = want.Labels
		dep.Spec = want.Spec
		dep.Spec.Replicas = hibReplicas(ce.Spec.Hibernation, dep.Spec.Replicas)
		return controllerutil.SetControllerReference(ce, dep, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("deployment: %w", err)
	}
	setHibernated(&ce.Status.Conditions, ce.Spec.Hibernation, ce.Generation)
	if ce.Spec.Hibernation { // scaled to zero; skip publish/autoenroll/readiness while parked
		meta.SetStatusCondition(&ce.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "Hibernated", Message: "spec.hibernation is set: enrollment server scaled to zero", ObservedGeneration: ce.Generation})
		return ctrl.Result{}, nil
	}

	if err := r.reconcilePublishCA(ctx, ce); err != nil {
		r.notReady(ce, "PublishingCA", fmt.Sprintf("publishing the issuing CA: %v", err))
		return ctrl.Result{RequeueAfter: wait}, nil
	}

	if err := r.reconcileAutoenroll(ctx, ce, host); err != nil {
		return ctrl.Result{}, fmt.Errorf("autoenroll GPO: %w", err)
	}

	if auth == sambav1.CertAuthKerberos {
		ready, err := r.reconcileKerberos(ctx, ce)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("kerberos: %w", err)
		}
		if !ready {
			r.notReady(ce, "KerberosProvisioning", "waiting for the service account + keytab (DC agent)")
			return ctrl.Result{RequeueAfter: shortWait}, nil
		}
	}

	if dep.Status.AvailableReplicas < 1 {
		r.notReady(ce, "Deploying", "enrollment server is starting")
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	meta.SetStatusCondition(&ce.Status.Conditions, metav1.Condition{
		Type: sambav1.ConditionReady, Status: metav1.ConditionTrue, Reason: "Ready",
		Message: "enrollment server is serving", ObservedGeneration: ce.Generation,
	})
	return ctrl.Result{}, nil
}

// reconcilePublishCA publishes the issuing CA into the directory (NTAuth/root) via a managed SambaTrustedCA,
// when spec.publishCA is set. It fetches the CA from OpenBao's public cert/ca endpoint (no token), stores it
// in a Secret and points a SambaTrustedCA at it. When disabled, it removes the managed objects.
func (r *SambaCertEnrollmentReconciler) reconcilePublishCA(ctx context.Context, ce *sambav1.SambaCertEnrollment) error {
	name := ce.Name + "-ca"
	enabled := ce.Spec.PublishCA == nil || *ce.Spec.PublishCA
	if !enabled {
		_ = client.IgnoreNotFound(r.Delete(ctx, &sambav1.SambaTrustedCA{Name: name, Namespace: ce.Namespace}))
		_ = client.IgnoreNotFound(r.Delete(ctx, &sambav1.SambaTrustedCA{Name: ce.Name + "-tls-ca", Namespace: ce.Namespace}))
		_ = client.IgnoreNotFound(r.Delete(ctx, &corev1.Secret{Name: name, Namespace: ce.Namespace}))
		ce.Status.CAThumbprint = ""
		return nil
	}
	der, err := openbao.FetchCA(ctx, ce.Spec.OpenBao.Address, ce.Spec.OpenBao.Mount, nil)
	if err != nil {
		return err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caSum := sha256.Sum256(der)
	newThumb := hex.EncodeToString(caSum[:])

	// CA rotation (S-19): the operator may only create/delete Secrets, never read or update them (decision
	// 0013). The CA Secret was create-once, so a rotated OpenBao CA was never republished — NTAuth kept the
	// old CA while status.caThumbprint already showed the new one. Now, when the fetched thumbprint no longer
	// matches what we published, delete the stale Secret so the create below rewrites it with the new CA
	// (gated on the thumbprint, like the S-02 federation migration — no churn once they match).
	// CAVEAT: since the NTAuth reconcile (S-10 A) removes a CA that leaves the Secret, this drops the OLD CA
	// in one step — certificates it issued are refused at the next KDC restart. A clean rotation keeps BOTH
	// CAs published during a transition; the operator can neither read the old Secret nor re-fetch the old CA
	// from OpenBao, so that (and moving this outbound fetch off the operator) is a residual.
	if ce.Status.CAThumbprint != "" && ce.Status.CAThumbprint != newThumb {
		// R-01: delete only the CA Secret we created, by the UID recorded at creation — never by name alone.
		if uid := ce.Status.CASecretUID; uid != "" {
			u := types.UID(uid)
			if err := r.Delete(ctx, &corev1.Secret{Name: name, Namespace: ce.Namespace}, client.Preconditions{UID: &u}); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
				return err
			}
		}
	}
	sec := &corev1.Secret{Name: name, Namespace: ce.Namespace, Labels: resources.CELabels(ce)}
	sec.Data = map[string][]byte{"ca.crt": caPEM}
	if err := controllerutil.SetControllerReference(ce, sec, r.Scheme); err != nil {
		return err
	}
	if err := r.Create(ctx, sec); err == nil {
		ce.Status.CASecretUID = string(sec.UID)
	} else if !apierrors.IsAlreadyExists(err) {
		return err
	}

	tca := &sambav1.SambaTrustedCA{Name: name, Namespace: ce.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, tca, func() error {
		tca.Labels = resources.CELabels(ce)
		tca.Spec.DomainRef = ce.Spec.DomainRef
		tca.Spec.CASecretRef = corev1.LocalObjectReference{Name: name}
		tca.Spec.Key = "ca.crt"
		return controllerutil.SetControllerReference(ce, tca, r.Scheme)
	}); err != nil {
		return err
	}

	// Also publish the CA that signs the enrollment endpoint's TLS certificate into the domain's trusted-root
	// distribution point (CN=Certification Authorities) — NOT NTAuth, since it does not issue logon certs. A
	// domain member then trusts the CEP's HTTPS endpoint automatically (via the enterprise-root sync on its GP
	// refresh), so autoenrollment no longer fails with 0x80072F0D requiring a manual root import. When the TLS
	// issuer shares the enrollment PKI root this is a harmless duplicate; when it is a distinct cert-manager
	// issuer it is what lets the client reach the endpoint. The SambaTrustedCA controller reads the
	// cert-manager TLS Secret (key ca.crt) — the operator itself never reads it.
	ntAuthOff, rootOn := false, true
	tlsCA := &sambav1.SambaTrustedCA{Name: ce.Name + "-tls-ca", Namespace: ce.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, tlsCA, func() error {
		tlsCA.Labels = resources.CELabels(ce)
		tlsCA.Spec.DomainRef = ce.Spec.DomainRef
		tlsCA.Spec.CASecretRef = corev1.LocalObjectReference{Name: resources.CETLSSecret(ce)}
		tlsCA.Spec.Key = "ca.crt"
		tlsCA.Spec.NTAuth = &ntAuthOff
		tlsCA.Spec.RootStore = &rootOn
		return controllerutil.SetControllerReference(ce, tlsCA, r.Scheme)
	}); err != nil {
		return err
	}

	ce.Status.CAThumbprint = newThumb
	return nil
}

// reconcileAutoenroll installs (or removes) the autoenrollment Group Policy as a managed SambaGroupPolicy
// linked to the domain root, pointing clients at this CEP endpoint. The rendered policy carries a MACHINE
// PolicyServer and, when any template is a user subtype, a USER PolicyServer too (so user/smime certs
// autoenroll in the per-user engine and self-publish to userCertificate). Opt-in via spec.autoenroll
// (nil = off), since it writes a domain-wide GPO.
func (r *SambaCertEnrollmentReconciler) reconcileAutoenroll(ctx context.Context, ce *sambav1.SambaCertEnrollment, host string) error {
	name := ce.Name + "-autoenroll"
	enabled := ce.Spec.Autoenroll != nil && *ce.Spec.Autoenroll
	if !enabled {
		_ = client.IgnoreNotFound(r.Delete(ctx, &sambav1.SambaGroupPolicy{Name: name, Namespace: ce.Namespace}))
		_ = client.IgnoreNotFound(r.Delete(ctx, &corev1.ConfigMap{Name: name, Namespace: ce.Namespace}))
		return nil
	}
	policyJSON, err := resources.CEAutoenrollPolicyJSON(ce, host)
	if err != nil {
		return err
	}
	cm := &corev1.ConfigMap{Name: name, Namespace: ce.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		cm.Labels = resources.CELabels(ce)
		cm.Data = map[string]string{"policy.json": policyJSON}
		return controllerutil.SetControllerReference(ce, cm, r.Scheme)
	}); err != nil {
		return err
	}
	gpo := &sambav1.SambaGroupPolicy{Name: name, Namespace: ce.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, gpo, func() error {
		gpo.Labels = resources.CELabels(ce)
		gpo.Spec.DomainRef = sambav1.LocalRef{Name: ce.Spec.DomainRef.Name}
		gpo.Spec.DisplayName = "CNDS autoenrollment (" + ce.Name + ")"
		gpo.Spec.Registry = &sambav1.RegistrySource{ConfigMapRef: corev1.LocalObjectReference{Name: name}, Key: "policy.json"}
		gpo.Spec.Links = []sambav1.GPOLink{{DomainRoot: true}}
		return controllerutil.SetControllerReference(ce, gpo, r.Scheme)
	}); err != nil {
		return err
	}
	return nil
}

// reconcileKerberos provisions, for auth=kerberos, a managed SambaUser (service account + SPN HTTP/<fqdn> +
// keytab Secret) and, unless disabled, a managed SambaDNSRecord (<fqdn> -> the Service address). The in-DC
// agent performs the directory writes and fills the keytab Secret (the operator never reads it, decision
// 0013). It returns ready once the SambaUser is Ready (account+SPN+keytab done).
func (r *SambaCertEnrollmentReconciler) reconcileKerberos(ctx context.Context, ce *sambav1.SambaCertEnrollment) (bool, error) {
	dom := &sambav1.SambaDomain{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: ce.Namespace, Name: ce.Spec.DomainRef.Name}, dom); err != nil {
		return false, fmt.Errorf("resolve domain realm: %w", err)
	}
	host := resources.CEKerberosHostname(ce, dom.Spec.Realm)
	acct := kerberosAccount(ce)

	// Account-rename migration (S-21): if the account name changed since last time (e.g. a long name whose
	// truncation now carries a collision hash), remove the OLD SambaUser — freeing its HTTP/<host> SPN — and
	// wait until it is gone before creating the new account, so Samba never sees two accounts with the same
	// SPN. No-op on the common path (the name is stable), and on first reconcile (no previous account).
	if prev := ce.Status.KerberosAccount; prev != "" && prev != acct {
		old := &sambav1.SambaUser{}
		switch err := r.Get(ctx, types.NamespacedName{Namespace: ce.Namespace, Name: prev}, old); {
		case err == nil:
			if old.DeletionTimestamp == nil {
				if derr := r.Delete(ctx, old); derr != nil && !apierrors.IsNotFound(derr) {
					return false, derr
				}
			}
			_ = r.Delete(ctx, &corev1.Secret{Namespace: ce.Namespace, Name: prev + "-pw"})
			return false, nil // wait until the old account (and its SPN) is really gone
		case apierrors.IsNotFound(err):
			// gone — safe to create the new account below
		default:
			return false, err
		}
	}
	ce.Status.KerberosAccount = acct

	// Service-account password: create-once (stable, so the keytab keys/kvno stay stable). Created, never
	// read back (operator has secrets create/delete only).
	pwName := acct + "-pw"
	pw := &corev1.Secret{Name: pwName, Namespace: ce.Namespace, Labels: resources.CELabels(ce)}
	pw.Data = map[string][]byte{"password": []byte(randomPassword())}
	if err := controllerutil.SetControllerReference(ce, pw, r.Scheme); err != nil {
		return false, err
	}
	if err := r.Create(ctx, pw); err != nil && !apierrors.IsAlreadyExists(err) {
		return false, err
	}

	// SambaUser: the in-DC agent creates the account, sets the SPN, and (spec.keytab) writes the keytab Secret.
	su := &sambav1.SambaUser{Name: acct, Namespace: ce.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, su, func() error {
		su.Labels = resources.CELabels(ce)
		su.Spec.DomainRef = sambav1.LocalRef{Name: ce.Spec.DomainRef.Name}
		su.Spec.SAMAccountName = acct
		su.Spec.PasswordSecretRef = sambav1.SecretKeyRef{Name: pwName, Key: "password"}
		su.Spec.ServicePrincipalNames = []string{"HTTP/" + host}
		su.Spec.Keytab = &sambav1.UserKeytab{SecretName: resources.CEKeytabSecret(ce)}
		// Service identity consumed via keytab (kinit by the CES server) — must not expire at the domain's max
		// password age, which would silently kill enrollment after ~42 days (criterion b, sibling of R-06).
		su.Spec.Flags = &sambav1.UserFlags{PasswordNeverExpires: true}
		return controllerutil.SetControllerReference(ce, su, r.Scheme)
	}); err != nil {
		return false, fmt.Errorf("service account: %w", err)
	}

	// Managed AD DNS record for the FQDN -> the Service address (skip if the host is outside the domain zone,
	// or manageDNS is false).
	zone := strings.ToLower(dom.Spec.Realm)
	manageDNS := ce.Spec.Kerberos == nil || ce.Spec.Kerberos.ManageDNS == nil || *ce.Spec.Kerberos.ManageDNS
	if manageDNS && strings.HasSuffix(host, "."+zone) {
		svc := &corev1.Service{}
		if err := r.Get(ctx, types.NamespacedName{Namespace: ce.Namespace, Name: resources.CEName(ce)}, svc); err != nil {
			return false, err
		}
		if ip := serviceAddress(svc); ip != "" {
			label := strings.TrimSuffix(host, "."+zone)
			rec := &sambav1.SambaDNSRecord{Name: acct + "-a", Namespace: ce.Namespace}
			if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, rec, func() error {
				rec.Labels = resources.CELabels(ce)
				rec.Spec.DomainRef = sambav1.LocalRef{Name: ce.Spec.DomainRef.Name}
				rec.Spec.Name = label
				rec.Spec.Type = "A"
				rec.Spec.Data = []string{ip}
				return controllerutil.SetControllerReference(ce, rec, r.Scheme)
			}); err != nil {
				return false, fmt.Errorf("dns record: %w", err)
			}
		}
	}

	return meta.IsStatusConditionTrue(su.Status.Conditions, sambav1.ConditionReady), nil
}

// kerberosAccount is the sAMAccountName of the CES service account (<=20 chars, pattern-valid). When the
// name is too long to fit, the truncation is made collision-resistant by appending a short hash of the
// resource's identity (S-21): otherwise two enrollments sharing a 20-char prefix would collapse to the same
// account — and the same <account>-pw Secret, letting one take over the other's credential.
func kerberosAccount(ce *sambav1.SambaCertEnrollment) string {
	n := "ces-" + ce.Name
	if len(n) <= 20 {
		return n
	}
	sum := sha256.Sum256([]byte(ce.Namespace + "/" + ce.Name))
	return n[:13] + "-" + hex.EncodeToString(sum[:])[:6] // 13 + "-" + 6 = 20
}

// serviceAddress returns the Service's external IP (LoadBalancer ingress) or, as an in-cluster fallback, its
// ClusterIP — the address an AD DNS A record points at.
func serviceAddress(svc *corev1.Service) string {
	for _, ing := range svc.Status.LoadBalancer.Ingress {
		if ing.IP != "" {
			return ing.IP
		}
	}
	if svc.Spec.ClusterIP != "" && svc.Spec.ClusterIP != corev1.ClusterIPNone {
		return svc.Spec.ClusterIP
	}
	return ""
}

func randomPassword() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b) + "Aa1!" // guarantee AD complexity classes
}

func (r *SambaCertEnrollmentReconciler) notReady(ce *sambav1.SambaCertEnrollment, reason, msg string) {
	meta.SetStatusCondition(&ce.Status.Conditions, metav1.Condition{
		Type: sambav1.ConditionReady, Status: metav1.ConditionFalse, Reason: reason, Message: msg, ObservedGeneration: ce.Generation,
	})
}

func (r *SambaCertEnrollmentReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaCertEnrollment{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ServiceAccount{}).
		Named("sambacertenrollment").
		Complete(r)
}
