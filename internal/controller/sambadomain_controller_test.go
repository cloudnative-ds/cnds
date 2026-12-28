package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/cloudnative-ds/cnds/internal/agent"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

var nsCounter int

func newNamespace(t *testing.T) string {
	t.Helper()
	nsCounter++
	name := fmt.Sprintf("t%d-%d", time.Now().UnixNano()%100000, nsCounter)
	if err := k8s.Create(context.Background(), &corev1.Namespace{Name: name}); err != nil {
		t.Fatal(err)
	}
	return name
}

func newDomain(ns string, mut ...func(*sambav1.SambaDomain)) *sambav1.SambaDomain {
	d := &sambav1.SambaDomain{
		Name: "corp", Namespace: ns,
		Spec: sambav1.SambaDomainSpec{
			Realm: "CORP.EXAMPLE.ORG", NetbiosName: "CORP",
			TLS:     sambav1.TLSSpec{IssuerRef: sambav1.IssuerRef{Name: "ca"}},
			Network: sambav1.NetworkSpec{DCAddressing: sambav1.AddressingClusterIP}, // envtest has no LoadBalancer
		},
	}
	for _, m := range mut {
		m(d)
	}
	return d
}

func get[T client.Object](t *testing.T, obj T, ns, name string) T {
	t.Helper()
	if err := k8s.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, obj); err != nil {
		t.Fatalf("get %T %s: %v", obj, name, err)
	}
	return obj
}

func exists(obj client.Object, ns, name string) bool {
	err := k8s.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, obj)
	return !apierrors.IsNotFound(err)
}

// simulateCluster plays the parts envtest lacks: cert-manager issues the TLS Secret, the kubelet runs the pod.
func simulateCluster(t *testing.T, ns string, podReady bool) {
	t.Helper()
	ctx := context.Background()
	cert := &unstructured.Unstructured{}
	cert.SetAPIVersion("cert-manager.io/v1")
	cert.SetKind("Certificate")
	if exists(cert, ns, "corp-dc-0") {
		if rev, _, _ := unstructured.NestedInt64(cert.Object, "status", "revision"); rev == 0 {
			_ = unstructured.SetNestedField(cert.Object, int64(1), "status", "revision")
			_ = unstructured.SetNestedSlice(cert.Object, []any{map[string]any{"type": "Ready", "status": "True"}}, "status", "conditions")
			if err := k8s.Update(ctx, cert); err != nil && !apierrors.IsConflict(err) {
				t.Fatal(err)
			}
		}
	}
	pod := &corev1.Pod{}
	if exists(pod, ns, "corp-dc-0") && pod.DeletionTimestamp.IsZero() {
		cond := corev1.ConditionFalse
		if podReady {
			cond = corev1.ConditionTrue
		}
		pod.Status.Phase = corev1.PodRunning
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "samba", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
		pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: cond}}
		if err := k8s.Status().Update(ctx, pod); err != nil && !apierrors.IsConflict(err) {
			t.Fatal(err)
		}
	}
}

func reconcileOnce(t *testing.T, r *SambaDomainReconciler, ns string) ctrl.Result {
	t.Helper()
	res, err := r.Reconcile(context.Background(), ctrl.Request{Namespace: ns, Name: "corp"})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return res
}

// reconcileUntil reconciles, simulating the cluster between loops, until cond holds.
func reconcileUntil(t *testing.T, r *SambaDomainReconciler, ns string, cond func(*sambav1.SambaDomain) bool) *sambav1.SambaDomain {
	t.Helper()
	for range 30 {
		reconcileOnce(t, r, ns)
		simulateCluster(t, ns, true)
		d := get(t, &sambav1.SambaDomain{}, ns, "corp")
		if cond(d) {
			return d
		}
	}
	d := get(t, &sambav1.SambaDomain{}, ns, "corp")
	t.Fatalf("condition not reached; status: %+v", d.Status)
	return nil
}

func isReady(d *sambav1.SambaDomain) bool {
	return meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionReady)
}

// --- CEL validation (spec §5.9) ---

func TestCEL(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	d := newDomain(ns)
	if err := k8s.Create(ctx, d); err != nil {
		t.Fatal(err)
	}
	t.Run("realm-immutable", func(t *testing.T) {
		cur := get(t, &sambav1.SambaDomain{}, ns, "corp")
		cur.Spec.Realm = "OTHER.EXAMPLE.ORG"
		err := k8s.Update(ctx, cur)
		if err == nil || !strings.Contains(err.Error(), "realm is immutable") {
			t.Fatalf("want 'realm is immutable', got %v", err)
		}
	})
	t.Run("netbios-immutable", func(t *testing.T) {
		cur := get(t, &sambav1.SambaDomain{}, ns, "corp")
		cur.Spec.NetbiosName = "OTHER"
		err := k8s.Update(ctx, cur)
		if err == nil || !strings.Contains(err.Error(), "netbiosName is immutable") {
			t.Fatalf("want 'netbiosName is immutable', got %v", err)
		}
	})
	t.Run("management-defaults-to-detached", func(t *testing.T) {
		if m := get(t, &sambav1.SambaDomain{}, ns, "corp").Spec.Management; m != sambav1.ManagementDetached {
			t.Fatalf("default management = %q", m)
		}
	})
	t.Run("management-detached-to-managed-refused", func(t *testing.T) {
		cur := get(t, &sambav1.SambaDomain{}, ns, "corp")
		cur.Spec.Management = sambav1.ManagementManaged
		err := k8s.Update(ctx, cur)
		if err == nil || !strings.Contains(err.Error(), "management can only change from Managed to Detached") {
			t.Fatalf("want CEL refusal, got %v", err)
		}
	})
	t.Run("management-managed-to-detached-allowed", func(t *testing.T) {
		m := newDomain(ns, func(d *sambav1.SambaDomain) { d.Name = "managed"; d.Spec.Management = sambav1.ManagementManaged })
		if err := k8s.Create(ctx, m); err != nil {
			t.Fatal(err)
		}
		cur := get(t, &sambav1.SambaDomain{}, ns, "managed")
		cur.Spec.Management = sambav1.ManagementDetached
		if err := k8s.Update(ctx, cur); err != nil {
			t.Fatalf("Managed -> Detached must be allowed: %v", err)
		}
	})
	reject := func(name, want string, mut func(*sambav1.SambaDomain)) {
		t.Run(name, func(t *testing.T) {
			x := newDomain(ns, mut)
			if x.Name == "corp" {
				x.Name = "x" + strings.ToLower(name)
			}
			err := k8s.Create(ctx, x)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("want error containing %q, got %v", want, err)
			}
		})
	}
	reject("dc-set-name-invalid", "spec.dcs", func(d *sambav1.SambaDomain) {
		d.Spec.DCs = []sambav1.DCSet{{Name: "Bad_Name", Count: 1}}
	})
	reject("realm-upper-case", "spec.realm", func(d *sambav1.SambaDomain) { d.Spec.Realm = "corp.example.org" })
	reject("netbios-15-chars", "spec.netbiosName", func(d *sambav1.SambaDomain) { d.Spec.NetbiosName = "ABCDEFGHIJKLMNOP" })
	reject("name-13-chars", "at most 13 characters", func(d *sambav1.SambaDomain) { d.Name = strings.Repeat("a", 51) })
	reject("issuer-required", "issuerRef.name", func(d *sambav1.SambaDomain) { d.Spec.TLS.IssuerRef.Name = "" })
}

// --- Creation, single provisioning, restart (spec §5.1, §5.2) ---

func TestCreateProvisionsOnceThenReady(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns)); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAgent{}
	r := newReconciler(fake)
	d := reconcileUntil(t, r, ns, isReady)

	if d.Status.DomainSID != "S-1-5-21-1111-2222-3333" || fake.provisions != 1 {
		t.Fatalf("sid=%q provisions=%d", d.Status.DomainSID, fake.provisions)
	}
	if !meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionProvisioned) {
		t.Fatal("Provisioned condition")
	}
	admin := get(t, &corev1.Secret{}, ns, "corp-admin")
	if len(admin.Data["password"]) < 20 {
		t.Fatal("generated admin password")
	}
	svc := get(t, &corev1.Service{}, ns, "corp-dc-0")
	cmBoot := get(t, &corev1.ConfigMap{}, ns, "corp-dc-0-config").Data["bootstrap.json"]
	if !strings.Contains(cmBoot, `"hostIP":"`+svc.Spec.ClusterIP+`"`) || !strings.Contains(cmBoot, `"hostName":"dc-0"`) ||
		strings.Contains(cmBoot, string(admin.Data["password"])) {
		t.Fatalf("bootstrap parameters must register the Service address and hold no secret: %s", cmBoot)
	}
	pod := get(t, &corev1.Pod{}, ns, "corp-dc-0")
	if pod.Spec.InitContainers[0].Image != "registry.example/operator@sha256:1" || pod.Spec.Containers[0].Command[0] != resources.AgentBinary {
		t.Fatal("the agent must come from the operator image")
	}
	if !hasBootstrapOrder(pod) {
		t.Fatal("the first pod carries the bootstrap order")
	}
	if d.Status.DomainControllers[0].Address != svc.Spec.ClusterIP || d.Status.DNS.Nameservers[0] != svc.Spec.ClusterIP {
		t.Fatalf("status address: %+v", d.Status)
	}
	cm := get(t, &corev1.ConfigMap{}, ns, "corp-dc-0-config")
	if !strings.Contains(cm.Data["smb.conf"], "realm = CORP.EXAMPLE.ORG") ||
		!strings.Contains(cm.Data["smb.conf"], "--current-ip="+svc.Spec.ClusterIP) {
		t.Fatalf("smb.conf:\n%s", cm.Data["smb.conf"])
	}
	get(t, &corev1.Service{}, ns, "corp")
	get(t, &corev1.PersistentVolumeClaim{}, ns, "corp-dc-0")
	if !strings.Contains(strings.Join(d.Finalizers, ","), resources.Finalizer) {
		t.Fatal("finalizer")
	}

	t.Run("pod-restart-keeps-identity", func(t *testing.T) {
		pod := get(t, &corev1.Pod{}, ns, "corp-dc-0")
		oldUID := pod.UID
		if err := k8s.Delete(ctx, pod); err != nil {
			t.Fatal(err)
		}
		d := reconcileUntil(t, r, ns, func(d *sambav1.SambaDomain) bool {
			p := &corev1.Pod{}
			return exists(p, ns, "corp-dc-0") && p.UID != oldUID && isReady(d)
		})
		if fake.provisions != 1 || d.Status.DomainSID != "S-1-5-21-1111-2222-3333" {
			t.Fatalf("restart must not reprovision: provisions=%d sid=%s", fake.provisions, d.Status.DomainSID)
		}
		if hasBootstrapOrder(get(t, &corev1.Pod{}, ns, "corp-dc-0")) {
			t.Fatal("once the SID is known, pods no longer carry the bootstrap order")
		}
	})
}

// --- Operator restart: nothing restarted, nothing written (J1 criterion, envtest side) ---

func TestOperatorRestartWritesNothing(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns)); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAgent{}
	reconcileUntil(t, newReconciler(fake), ns, isReady)

	versions := func() map[string]string {
		out := map[string]string{}
		for name, obj := range map[string]client.Object{
			"domain": &sambav1.SambaDomain{}, "pod": &corev1.Pod{}, "dcsvc": &corev1.Service{}, "domsvc": &corev1.Service{},
			"cm": &corev1.ConfigMap{}, "pvc": &corev1.PersistentVolumeClaim{}, "admin": &corev1.Secret{},
		} {
			n := map[string]string{"domain": "corp", "pod": "corp-dc-0", "dcsvc": "corp-dc-0", "domsvc": "corp",
				"cm": "corp-dc-0-config", "pvc": "corp-dc-0", "admin": "corp-admin"}[name]
			out[name] = get(t, obj, ns, n).GetResourceVersion()
		}
		return out
	}
	before := versions()
	// A new reconciler is a restarted operator: empty memory, same cluster.
	restarted := newReconciler(fake)
	for range 3 {
		reconcileOnce(t, restarted, ns)
	}
	after := versions()
	for k := range before {
		if before[k] != after[k] {
			t.Errorf("%s was written after operator restart (resourceVersion %s -> %s)", k, before[k], after[k])
		}
	}
	if fake.provisions != 1 {
		t.Fatalf("operator restart must not provision: %d", fake.provisions)
	}
}

// --- Loss of the last DC volume (spec §5.6) ---

func TestDataLossWhenVolumeOfLastDCIsGone(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns)); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAgent{}
	r := newReconciler(fake)
	reconcileUntil(t, r, ns, isReady)

	_ = k8s.Delete(ctx, get(t, &corev1.Pod{}, ns, "corp-dc-0"))
	pvc := get(t, &corev1.PersistentVolumeClaim{}, ns, "corp-dc-0")
	pvc.Finalizers = nil // no pvc-protection controller in envtest
	_ = k8s.Update(ctx, pvc)
	_ = k8s.Delete(ctx, pvc)

	d := reconcileUntil(t, r, ns, func(d *sambav1.SambaDomain) bool {
		return meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionDataLoss)
	})
	for range 3 {
		reconcileOnce(t, r, ns)
	}
	if exists(&corev1.PersistentVolumeClaim{}, ns, "corp-dc-0") || exists(&corev1.Pod{}, ns, "corp-dc-0") {
		t.Fatal("no new volume nor pod after data loss")
	}
	if fake.provisions != 1 || isReady(d) {
		t.Fatalf("never reprovision: provisions=%d", fake.provisions)
	}
}

// Volume replaced by an empty one while status has a SID: also data loss, never provision.
func TestDataLossWhenVolumeIsEmpty(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns)); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAgent{}
	r := newReconciler(fake)
	reconcileUntil(t, r, ns, isReady)
	fake.sid = "" // the volume no longer holds the domain
	_ = k8s.Delete(ctx, get(t, &corev1.Pod{}, ns, "corp-dc-0"))
	restarted := newReconciler(fake)
	reconcileUntil(t, restarted, ns, func(d *sambav1.SambaDomain) bool {
		return meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionDataLoss)
	})
	if fake.provisions != 1 {
		t.Fatalf("never reprovision: %d", fake.provisions)
	}
}

// An existing volume (Retain, domain recreated) is adopted, not reprovisioned.
func TestExistingVolumeIsAdopted(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns)); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAgent{sid: "S-1-5-21-9-9-9"}
	d := reconcileUntil(t, newReconciler(fake), ns, isReady)
	if fake.provisions != 0 || d.Status.DomainSID != "S-1-5-21-9-9-9" {
		t.Fatalf("provisions=%d sid=%s", fake.provisions, d.Status.DomainSID)
	}
}

// --- Deletion (spec §5.10, J1 criterion) ---

func TestDeletionHonoursReclaimPolicy(t *testing.T) {
	for _, policy := range []sambav1.ReclaimPolicy{sambav1.ReclaimRetain, sambav1.ReclaimDelete} {
		t.Run(string(policy), func(t *testing.T) {
			ctx := context.Background()
			ns := newNamespace(t)
			if err := k8s.Create(ctx, newDomain(ns, func(d *sambav1.SambaDomain) { d.Spec.Storage.ReclaimPolicy = policy })); err != nil {
				t.Fatal(err)
			}
			r := newReconciler(&fakeAgent{})
			reconcileUntil(t, r, ns, isReady)
			if err := k8s.Delete(ctx, get(t, &sambav1.SambaDomain{}, ns, "corp")); err != nil {
				t.Fatal(err)
			}
			reconcileOnce(t, r, ns)
			if exists(&sambav1.SambaDomain{}, ns, "corp") {
				t.Fatal("finalizer not removed")
			}
			for name, obj := range map[string]client.Object{"corp-dc-0": &corev1.Pod{}, "corp": &corev1.Service{}, "corp-dc-0-tls": &corev1.Secret{}} {
				if exists(obj, ns, name) {
					t.Errorf("%T %s must be deleted", obj, name)
				}
			}
			if exists(&corev1.Service{}, ns, "corp-dc-0") {
				t.Error("DC service must be deleted")
			}
			pvcLeft := exists(&corev1.PersistentVolumeClaim{}, ns, "corp-dc-0")
			adminLeft := exists(&corev1.Secret{}, ns, "corp-admin")
			if policy == sambav1.ReclaimRetain && (!pvcLeft || !adminLeft) {
				t.Fatalf("Retain keeps the volume and its password: pvc=%v admin=%v", pvcLeft, adminLeft)
			}
			if policy == sambav1.ReclaimDelete && pvcLeft {
				pvc := get(t, &corev1.PersistentVolumeClaim{}, ns, "corp-dc-0")
				if pvc.DeletionTimestamp.IsZero() {
					t.Fatal("Delete removes the volume")
				}
			}
		})
	}
}

// --- Security profile (spec §4) ---

func TestWeakeningOverrideRaisesCondition(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns, func(d *sambav1.SambaDomain) {
		d.Spec.Security.Overrides = map[string]string{"ntlm auth": "ntlmv2-only"}
	})); err != nil {
		t.Fatal(err)
	}
	rec := newFakeEventRecorder(100)
	r := newReconciler(&fakeAgent{})
	r.Recorder = rec
	d := reconcileUntil(t, r, ns, isReady)
	c := meta.FindStatusCondition(d.Status.Conditions, sambav1.ConditionSecurityProfileWeakened)
	if c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "ntlm auth") {
		t.Fatalf("condition = %+v", c)
	}
	found := false
	for len(rec.Events) > 0 {
		if e := <-rec.Events; strings.Contains(e, ReasonWeakened) && strings.Contains(e, "ntlm auth") {
			found = true
		}
	}
	if !found {
		t.Fatal("an Event must name the weakened parameter")
	}
}

func TestManagedParameterOverrideIsRejected(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns, func(d *sambav1.SambaDomain) {
		d.Spec.Security.Overrides = map[string]string{"acl_xattr:security_acl_name": "security.NTACL"}
	})); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAgent{}
	r := newReconciler(fake)
	for range 3 {
		reconcileOnce(t, r, ns)
	}
	d := get(t, &sambav1.SambaDomain{}, ns, "corp")
	c := meta.FindStatusCondition(d.Status.Conditions, sambav1.ConditionReady)
	if c == nil || c.Reason != ReasonInvalidConfiguration || exists(&corev1.Pod{}, ns, "corp-dc-0") || fake.provisions != 0 {
		t.Fatalf("invalid override must stop before any pod: %+v", c)
	}
}

func TestMissingUserAdminSecret(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns, func(d *sambav1.SambaDomain) {
		d.Spec.AdminPasswordSecretRef = &sambav1.SecretKeyRef{Name: "mine"}
	})); err != nil {
		t.Fatal(err)
	}
	fake := &fakeAgent{}
	r := newReconciler(fake)
	for range 8 {
		reconcileOnce(t, r, ns)
		simulateCluster(t, ns, false)
	}
	d := get(t, &sambav1.SambaDomain{}, ns, "corp")
	c := meta.FindStatusCondition(d.Status.Conditions, sambav1.ConditionReady)
	if c == nil || c.Reason != ReasonAdminSecretMissing || exists(&corev1.Secret{}, ns, "mine") || fake.provisions != 0 {
		t.Fatalf("operator must not generate a secret the user named, nor provision: %+v", c)
	}
	// The user creates the Secret: provisioning proceeds.
	if err := k8s.Create(ctx, &corev1.Secret{Name: "mine", Namespace: ns,
		Data: map[string][]byte{"password": []byte("User-Pw-1aA!")}}); err != nil {
		t.Fatal(err)
	}
	reconcileUntil(t, r, ns, isReady)
	if fake.provisions != 1 {
		t.Fatalf("provisions = %d", fake.provisions)
	}
}

// Creation order: nothing runs before the Service has an address (the DC registers it at provisioning).
func TestWaitsForServiceAddressBeforePod(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns, func(d *sambav1.SambaDomain) {
		d.Spec.Network.DCAddressing = sambav1.AddressingLoadBalancer
	})); err != nil {
		t.Fatal(err)
	}
	r := newReconciler(&fakeAgent{})
	for range 3 {
		reconcileOnce(t, r, ns)
	}
	d := get(t, &sambav1.SambaDomain{}, ns, "corp")
	c := meta.FindStatusCondition(d.Status.Conditions, sambav1.ConditionReady)
	if c == nil || c.Reason != ReasonWaitingForAddress {
		t.Fatalf("condition = %+v", c)
	}
	if exists(&corev1.Pod{}, ns, "corp-dc-0") || exists(&corev1.PersistentVolumeClaim{}, ns, "corp-dc-0") {
		t.Fatal("no pod nor volume before the address is known")
	}
	if get(t, &corev1.Service{}, ns, "corp-dc-0").Spec.Type != corev1.ServiceTypeLoadBalancer {
		t.Fatal("LoadBalancer is requested")
	}
}

func hasBootstrapOrder(p *corev1.Pod) bool {
	for _, e := range p.Spec.Containers[0].Env {
		if e.Name == agent.BootstrapEnv {
			return true
		}
	}
	return false
}

// The generated ClusterRole must never grant exec nor Secret read. The e2e suite checks
// the effective rights on the cluster; this test catches a regression in the kubebuilder markers.
func TestGeneratedRoleHasNoExecNorSecretRead(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "config", "rbac", "role.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	role := &rbacv1.ClusterRole{}
	if err := yaml.Unmarshal(b, role); err != nil {
		t.Fatal(err)
	}
	for _, r := range role.Rules {
		for _, res := range r.Resources {
			if res == "pods/exec" || res == "pods/attach" || res == "pods/portforward" {
				t.Errorf("role grants %s", res)
			}
			if res == "secrets" {
				for _, v := range r.Verbs {
					if v != "create" && v != "delete" {
						t.Errorf("role grants %s on secrets", v)
					}
				}
			}
		}
	}
}

// TestPrevProvisionedKeyedByName locks Q-08: the sticky Provisioned flag is carried by DC NAME, so
// reordering or removing a DC set never moves one DC's flag (and its data-loss semantics) onto another.
func TestPrevProvisionedKeyedByName(t *testing.T) {
	prev := []sambav1.DomainControllerStatus{
		{Name: "corp-dc-0", Provisioned: true},
		{Name: "corp-dc-1", Provisioned: false},
	}
	reordered := []sambav1.DomainControllerStatus{prev[1], prev[0]} // as a set reorder would shift indices
	if !prevProvisioned(prev, "corp-dc-0") || prevProvisioned(prev, "corp-dc-1") {
		t.Fatal("baseline by-name lookup is wrong")
	}
	if !prevProvisioned(reordered, "corp-dc-0") {
		t.Error("corp-dc-0 lost its Provisioned flag after reordering (the index-based regression)")
	}
	if prevProvisioned(reordered, "corp-dc-1") {
		t.Error("corp-dc-1 wrongly gained a Provisioned flag after reordering")
	}
	if prevProvisioned(prev, "corp-dc-9") {
		t.Error("an absent DC must read as not provisioned")
	}
}
