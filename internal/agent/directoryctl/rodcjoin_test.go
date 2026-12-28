package directoryctl

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func rodcEnv(t *testing.T, objs ...runtime.Object) *Env {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = sambav1.AddToScheme(scheme)
	cl := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objs...).Build()
	return &Env{Client: cl, Reader: cl, Namespace: "ns", Domain: "rotest"}
}

func TestEnsureRODCJoinSecretsCreatesFromAdmin(t *testing.T) {
	admin := &corev1.Secret{
		Name: "rotest-admin", Namespace: "ns",
		Data: map[string][]byte{"password": []byte("S3cret-Pw")},
	}
	e := rodcEnv(t, admin)

	d := &sambav1.SambaDomain{
		Name: "rotest", Namespace: "ns",
		Annotations: map[string]string{sambav1.RODCJoinAnnotationPrefix + "edgero": "requested"},
	}
	if err := e.ensureRODCJoinSecrets(context.Background(), d); err != nil {
		t.Fatalf("ensureRODCJoinSecrets: %v", err)
	}
	got := &corev1.Secret{}
	if err := e.Reader.Get(context.Background(), types.NamespacedName{Namespace: "ns", Name: "edgero-rodc-join"}, got); err != nil {
		t.Fatalf("expected edgero-rodc-join to be created: %v", err)
	}
	if string(got.Data["username"]) != "Administrator" || string(got.Data["password"]) != "S3cret-Pw" {
		t.Errorf("unexpected join secret contents: user=%q", got.Data["username"])
	}
	if got.Labels["app.kubernetes.io/managed-by"] != "cnds" {
		t.Errorf("join secret not labelled managed-by cnds")
	}
}

func TestEnsureRODCJoinSecretsNoAnnotationNoSecret(t *testing.T) {
	admin := &corev1.Secret{
		Name: "rotest-admin", Namespace: "ns",
		Data: map[string][]byte{"password": []byte("S3cret-Pw")},
	}
	e := rodcEnv(t, admin)
	d := &sambav1.SambaDomain{Name: "rotest", Namespace: "ns"}
	if err := e.ensureRODCJoinSecrets(context.Background(), d); err != nil {
		t.Fatalf("ensureRODCJoinSecrets: %v", err)
	}
	got := &corev1.Secret{}
	err := e.Reader.Get(context.Background(), types.NamespacedName{Namespace: "ns", Name: "edgero-rodc-join"}, got)
	if err == nil {
		t.Errorf("no annotation: no RODC join secret should be created")
	}
}
