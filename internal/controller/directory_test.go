package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

func gatekeeper(kind string) *DirectoryGatekeeper {
	for _, k := range DirectoryKinds {
		if k.Name == kind {
			return &DirectoryGatekeeper{Client: k8s, Kind: k}
		}
	}
	panic(kind)
}

func gate(t *testing.T, g *DirectoryGatekeeper, ns string) {
	t.Helper()
	if _, err := g.Reconcile(context.Background(), ctrl.Request{Namespace: ns, Name: "devs"}); err != nil {
		t.Fatal(err)
	}
}

func newGroup(ns, domain string) *sambav1.SambaGroup {
	return &sambav1.SambaGroup{
		Name: "devs", Namespace: ns, Finalizers: []string{sambav1.DirectoryFinalizer},
		Spec: sambav1.SambaGroupSpec{DomainRef: sambav1.LocalRef{Name: domain}, Name: "devs"},
	}
}

// Detached domains never apply directory resources: the gatekeeper says why.
func TestGatekeeperDetachedDomain(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns)); err != nil { // default: Detached
		t.Fatal(err)
	}
	if err := k8s.Create(ctx, newGroup(ns, "corp")); err != nil {
		t.Fatal(err)
	}
	g := gatekeeper("sambagroup")
	gate(t, g, ns)
	grp := get(t, &sambav1.SambaGroup{}, ns, "devs")
	c := meta.FindStatusCondition(grp.Status.Conditions, "Ready")
	if c == nil || c.Status != metav1.ConditionFalse || c.Reason != sambav1.ReasonDomainDetached {
		t.Fatalf("condition = %+v", c)
	}
}

// Deleting a resource of a missing domain must not hang on its finalizer (spec §5.10).
func TestGatekeeperReleasesFinalizerWhenDomainIsGone(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newGroup(ns, "gone")); err != nil {
		t.Fatal(err)
	}
	g := gatekeeper("sambagroup")
	gate(t, g, ns)
	c := meta.FindStatusCondition(get(t, &sambav1.SambaGroup{}, ns, "devs").Status.Conditions, "Ready")
	if c == nil || c.Reason != sambav1.ReasonDomainNotFound {
		t.Fatalf("condition = %+v", c)
	}
	if err := k8s.Delete(ctx, get(t, &sambav1.SambaGroup{}, ns, "devs")); err != nil {
		t.Fatal(err)
	}
	gate(t, g, ns)
	if exists(&sambav1.SambaGroup{}, ns, "devs") {
		t.Fatal("finalizer must be released when the domain is gone")
	}
}

// A Managed domain is left to the DC agent: the gatekeeper does nothing.
func TestGatekeeperLeavesManagedDomainToAgent(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns, func(d *sambav1.SambaDomain) { d.Spec.Management = sambav1.ManagementManaged })); err != nil {
		t.Fatal(err)
	}
	if err := k8s.Create(ctx, newGroup(ns, "corp")); err != nil {
		t.Fatal(err)
	}
	gate(t, gatekeeper("sambagroup"), ns)
	if len(get(t, &sambav1.SambaGroup{}, ns, "devs").Status.Conditions) != 0 {
		t.Fatal("gatekeeper must not touch resources of a Managed domain")
	}
}

// Managed: the DC gets a ServiceAccount, a RoleBinding to the directory ClusterRole and an API token.
// Detaching removes all three.
func TestDirectoryAccessFollowsManagement(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	if err := k8s.Create(ctx, newDomain(ns, func(d *sambav1.SambaDomain) { d.Spec.Management = sambav1.ManagementManaged })); err != nil {
		t.Fatal(err)
	}
	r := newReconciler(&fakeAgent{})
	reconcileUntil(t, r, ns, isReady)
	rb := get(t, &rbacv1.RoleBinding{}, ns, "corp-dc-directory")
	if rb.RoleRef.Name != resources.DCDirectoryClusterRole || rb.Subjects[0].Name != "corp-dc" {
		t.Fatalf("role binding %+v", rb)
	}
	get(t, &corev1.ServiceAccount{}, ns, "corp-dc")
	pod := get(t, &corev1.Pod{}, ns, "corp-dc-0")
	if pod.Spec.ServiceAccountName != "corp-dc" || pod.Spec.AutomountServiceAccountToken == nil || !*pod.Spec.AutomountServiceAccountToken {
		t.Fatal("Managed DC pod mounts the token of its ServiceAccount")
	}
	oldUID := pod.UID

	d := get(t, &sambav1.SambaDomain{}, ns, "corp")
	d.Spec.Management = sambav1.ManagementDetached
	if err := k8s.Update(ctx, d); err != nil {
		t.Fatal(err)
	}
	reconcileUntil(t, r, ns, func(d *sambav1.SambaDomain) bool {
		p := &corev1.Pod{}
		return isReady(d) && exists(p, ns, "corp-dc-0") && p.UID != oldUID
	})
	if exists(&rbacv1.RoleBinding{}, ns, "corp-dc-directory") || exists(&corev1.ServiceAccount{}, ns, "corp-dc") {
		t.Fatal("detaching removes the directory access")
	}
	pod = get(t, &corev1.Pod{}, ns, "corp-dc-0")
	if pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		t.Fatal("a Detached DC pod has no API token")
	}
}
