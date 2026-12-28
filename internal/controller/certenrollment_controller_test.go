package controller

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func newCertEnrollment(ns string, mut func(*sambav1.SambaCertEnrollment)) *sambav1.SambaCertEnrollment {
	ce := &sambav1.SambaCertEnrollment{
		Name: "enroll", Namespace: ns,
		Spec: sambav1.SambaCertEnrollmentSpec{
			DomainRef: sambav1.LocalRef{Name: "corp"},
			OpenBao: sambav1.OpenBaoRef{
				Address: "http://openbao-internal.openbao.svc:8200", Mount: "pki",
				TokenSecretRef: sambav1.SecretKeyRef{Name: "bao-token", Key: "token"},
			},
			Templates: []sambav1.CertTemplate{{Name: "Machine", Role: "server"}, {Name: "User", Role: "user"}},
			Auth:      sambav1.CertAuthMTLS,
			TLS:       sambav1.TLSSpec{IssuerRef: sambav1.IssuerRef{Name: "ca"}},
		},
	}
	if mut != nil {
		mut(ce)
	}
	return ce
}

func reconcileCE(t *testing.T, r *SambaCertEnrollmentReconciler, ns string) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{Namespace: ns, Name: "enroll"}); err != nil {
		t.Fatal(err)
	}
}

func TestCertEnrollmentDeploys(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	r := &SambaCertEnrollmentReconciler{Client: k8s, Scheme: testScheme, Image: "icr.example/operator:test"}
	ce := newCertEnrollment(ns, func(c *sambav1.SambaCertEnrollment) {
		c.Spec.ClientCASecretRef = &corev1.LocalObjectReference{Name: "client-ca"}
		c.Spec.PublishCA = ptrFalse() // publishCA needs a reachable OpenBao; validated on-cluster, not here
	})
	if err := k8s.Create(ctx, ce); err != nil {
		t.Fatal(err)
	}
	reconcileCE(t, r, ns)

	dep := &appsv1.Deployment{}
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "corp-ces-enroll"}, dep); err != nil {
		t.Fatalf("deployment not created: %v", err)
	}
	args := strings.Join(dep.Spec.Template.Spec.Containers[0].Args, " ")
	for _, want := range []string{"/ces-server", "--auth=mtls", "--templates=Machine=server:machine,User=user:machine", "--bao-mount=pki", "--client-ca=/clientca/ca.crt", "--bao-token-file=/bao/token"} {
		if want == "/ces-server" {
			if dep.Spec.Template.Spec.Containers[0].Command[0] != "/ces-server" {
				t.Errorf("command = %v, want /ces-server", dep.Spec.Template.Spec.Containers[0].Command)
			}
			continue
		}
		if !strings.Contains(args, want) {
			t.Errorf("deployment args missing %q; got: %s", want, args)
		}
	}
	if dep.Spec.Template.Spec.Containers[0].Image != "icr.example/operator:test" {
		t.Errorf("image = %q", dep.Spec.Template.Spec.Containers[0].Image)
	}
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "corp-ces-enroll"}, &corev1.Service{}); err != nil {
		t.Fatalf("service not created: %v", err)
	}
	// Owner reference to the CE (GC on delete).
	if len(dep.OwnerReferences) == 0 || dep.OwnerReferences[0].Kind != "SambaCertEnrollment" {
		t.Errorf("deployment not owned by the SambaCertEnrollment: %+v", dep.OwnerReferences)
	}
}

func TestCertEnrollmentGatesUnsupportedAuth(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	r := &SambaCertEnrollmentReconciler{Client: k8s, Scheme: testScheme, Image: "op:test"}
	ce := newCertEnrollment(ns, func(c *sambav1.SambaCertEnrollment) { c.Spec.Auth = sambav1.CertAuthUsernamePassword })
	if err := k8s.Create(ctx, ce); err != nil {
		t.Fatal(err)
	}
	reconcileCE(t, r, ns)
	got := &sambav1.SambaCertEnrollment{}
	_ = k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "enroll"}, got)
	c := meta.FindStatusCondition(got.Status.Conditions, sambav1.ConditionReady)
	if c == nil || c.Status != metav1.ConditionFalse || c.Reason != "AuthModeUnsupported" {
		t.Fatalf("condition = %+v, want Ready=False/AuthModeUnsupported", c)
	}
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "corp-ces-enroll"}, &appsv1.Deployment{}); err == nil {
		t.Error("deployment should not be created for an unsupported auth mode")
	}
}

func TestCertEnrollmentRequiresClientCA(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	r := &SambaCertEnrollmentReconciler{Client: k8s, Scheme: testScheme, Image: "op:test"}
	ce := newCertEnrollment(ns, nil) // mtls, no clientCASecretRef
	if err := k8s.Create(ctx, ce); err != nil {
		t.Fatal(err)
	}
	reconcileCE(t, r, ns)
	got := &sambav1.SambaCertEnrollment{}
	_ = k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "enroll"}, got)
	c := meta.FindStatusCondition(got.Status.Conditions, sambav1.ConditionReady)
	if c == nil || c.Reason != "ClientCARequired" {
		t.Fatalf("condition = %+v, want ClientCARequired", c)
	}
}

func TestCertEnrollmentAutoenroll(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	r := &SambaCertEnrollmentReconciler{Client: k8s, Scheme: testScheme, Image: "op:test"}
	ce := newCertEnrollment(ns, func(c *sambav1.SambaCertEnrollment) {
		c.Spec.ClientCASecretRef = &corev1.LocalObjectReference{Name: "client-ca"}
		c.Spec.PublishCA = ptrFalse()
		c.Spec.Autoenroll = ptrTrue()
	})
	if err := k8s.Create(ctx, ce); err != nil {
		t.Fatal(err)
	}
	reconcileCE(t, r, ns)

	cm := &corev1.ConfigMap{}
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "enroll-autoenroll"}, cm); err != nil {
		t.Fatalf("autoenroll ConfigMap not created: %v", err)
	}
	for _, want := range []string{"AEPolicy", "PolicyServers", "AuthFlags", "/CEP/service.svc/CEP"} {
		if !strings.Contains(cm.Data["policy.json"], want) {
			t.Errorf("policy.json missing %q; got: %s", want, cm.Data["policy.json"])
		}
	}
	gpo := &sambav1.SambaGroupPolicy{}
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "enroll-autoenroll"}, gpo); err != nil {
		t.Fatalf("autoenroll SambaGroupPolicy not created: %v", err)
	}
	if gpo.Spec.Registry == nil || gpo.Spec.Registry.ConfigMapRef.Name != "enroll-autoenroll" {
		t.Errorf("GPO registry ref = %+v", gpo.Spec.Registry)
	}
	if len(gpo.Spec.Links) != 1 || !gpo.Spec.Links[0].DomainRoot {
		t.Errorf("GPO should link to the domain root; got %+v", gpo.Spec.Links)
	}
	if len(gpo.OwnerReferences) == 0 || gpo.OwnerReferences[0].Kind != "SambaCertEnrollment" {
		t.Errorf("GPO not owned by the SambaCertEnrollment: %+v", gpo.OwnerReferences)
	}
}

func TestCertEnrollmentKerberosProvisions(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	r := &SambaCertEnrollmentReconciler{Client: k8s, Scheme: testScheme, Image: "op:test"}
	dom := &sambav1.SambaDomain{
		Name: "corp", Namespace: ns,
		Spec: sambav1.SambaDomainSpec{Realm: "CORP.CNDS.TEST", NetbiosName: "CORP", TLS: sambav1.TLSSpec{IssuerRef: sambav1.IssuerRef{Name: "ca"}}},
	}
	if err := k8s.Create(ctx, dom); err != nil {
		t.Fatal(err)
	}
	ce := newCertEnrollment(ns, func(c *sambav1.SambaCertEnrollment) {
		c.Spec.Auth = sambav1.CertAuthKerberos
		c.Spec.PublishCA = ptrFalse()
		c.Spec.Autoenroll = ptrFalse()
	})
	if err := k8s.Create(ctx, ce); err != nil {
		t.Fatal(err)
	}
	reconcileCE(t, r, ns)

	// Managed service account with the HTTP SPN and a keytab request.
	su := &sambav1.SambaUser{}
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "ces-enroll"}, su); err != nil {
		t.Fatalf("SambaUser not created: %v", err)
	}
	if len(su.Spec.ServicePrincipalNames) != 1 || su.Spec.ServicePrincipalNames[0] != "HTTP/enroll.corp.cnds.test" {
		t.Errorf("SPN = %v, want [HTTP/enroll.corp.cnds.test]", su.Spec.ServicePrincipalNames)
	}
	if su.Spec.Keytab == nil || su.Spec.Keytab.SecretName != "corp-ces-enroll-krb-keytab" {
		t.Errorf("keytab request = %+v, want secretName corp-ces-enroll-krb-keytab", su.Spec.Keytab)
	}
	if su.Spec.PasswordSecretRef.Name != "ces-enroll-pw" {
		t.Errorf("passwordSecretRef = %+v", su.Spec.PasswordSecretRef)
	}
	if len(su.OwnerReferences) == 0 || su.OwnerReferences[0].Kind != "SambaCertEnrollment" {
		t.Errorf("SambaUser not owned by the SambaCertEnrollment: %+v", su.OwnerReferences)
	}
	// Service-account password Secret created (operator never reads it back).
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "ces-enroll-pw"}, &corev1.Secret{}); err != nil {
		t.Fatalf("password Secret not created: %v", err)
	}
	// Not Ready until the DC agent provisions the account+keytab (SambaUser has no Ready condition here).
	got := &sambav1.SambaCertEnrollment{}
	_ = k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "enroll"}, got)
	c := meta.FindStatusCondition(got.Status.Conditions, sambav1.ConditionReady)
	if c == nil || c.Status != metav1.ConditionFalse || c.Reason != "KerberosProvisioning" {
		t.Fatalf("condition = %+v, want Ready=False/KerberosProvisioning", c)
	}
	// The advertised endpoint must use the Kerberos FQDN (so the URL's SPN HTTP/<host> matches the keytab),
	// never the in-cluster .svc name — otherwise Windows requests an unregistered SPN and gets 401.
	if !strings.HasPrefix(got.Status.CESEndpoint, "https://enroll.corp.cnds.test:") {
		t.Errorf("CES endpoint = %q, want host enroll.corp.cnds.test (not the in-cluster .svc name)", got.Status.CESEndpoint)
	}
}

func ptrFalse() *bool { b := false; return &b }
func ptrTrue() *bool  { b := true; return &b }
