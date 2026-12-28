package controller

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func newScheduledBackup(ns string, mut func(*sambav1.SambaScheduledBackup)) *sambav1.SambaScheduledBackup {
	sb := &sambav1.SambaScheduledBackup{
		Name: "nightly", Namespace: ns,
		Spec: sambav1.SambaScheduledBackupSpec{
			Schedule:  "0 2 * * *",
			DomainRef: sambav1.LocalRef{Name: "corp"},
		},
	}
	if mut != nil {
		mut(sb)
	}
	return sb
}

func reconcileSSB(t *testing.T, r *SambaScheduledBackupReconciler, ns string) {
	t.Helper()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{Namespace: ns, Name: "nightly"}); err != nil {
		t.Fatal(err)
	}
}

func listScheduledBackupChildren(t *testing.T, ns string) []sambav1.SambaDomainBackup {
	t.Helper()
	var l sambav1.SambaDomainBackupList
	if err := k8s.List(context.Background(), &l, client.InNamespace(ns)); err != nil {
		t.Fatal(err)
	}
	return l.Items
}

// Immediate: the schedule stamps out exactly one backup at once, owned, with the domainRef propagated,
// and records it in status.
func TestScheduledBackupImmediate(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	r := &SambaScheduledBackupReconciler{Client: k8s, Scheme: testScheme}
	sb := newScheduledBackup(ns, func(s *sambav1.SambaScheduledBackup) {
		yes := true
		s.Spec.Immediate = &yes
	})
	if err := k8s.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	reconcileSSB(t, r, ns)

	got := listScheduledBackupChildren(t, ns)
	if len(got) != 1 {
		t.Fatalf("attendu 1 SambaDomainBackup, obtenu %d", len(got))
	}
	if got[0].Spec.DomainRef.Name != "corp" {
		t.Errorf("domainRef non propagé: %q", got[0].Spec.DomainRef.Name)
	}
	if len(got[0].OwnerReferences) == 0 || got[0].OwnerReferences[0].Name != "nightly" {
		t.Errorf("ownerReference vers la schedule manquante: %+v", got[0].OwnerReferences)
	}
	if got[0].Labels["cnds.dev/scheduled-backup"] != "nightly" {
		t.Errorf("label scheduled-backup manquant: %v", got[0].Labels)
	}

	var cur sambav1.SambaScheduledBackup
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "nightly"}, &cur); err != nil {
		t.Fatal(err)
	}
	if cur.Status.LastBackupName == "" || cur.Status.NextScheduleTime == nil {
		t.Errorf("status non renseigné: %+v", cur.Status)
	}
}

// Suspended: no backup is created and no next time is scheduled.
func TestScheduledBackupSuspended(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	r := &SambaScheduledBackupReconciler{Client: k8s, Scheme: testScheme}
	sb := newScheduledBackup(ns, func(s *sambav1.SambaScheduledBackup) {
		yes := true
		s.Spec.Immediate = &yes
		s.Spec.Suspend = &yes
	})
	if err := k8s.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	reconcileSSB(t, r, ns)

	if got := listScheduledBackupChildren(t, ns); len(got) != 0 {
		t.Fatalf("suspendu : attendu 0 backup, obtenu %d", len(got))
	}
}

// Future cron, not immediate: nothing fires now, but the next due time is published.
func TestScheduledBackupFutureCronNoBackupYet(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	r := &SambaScheduledBackupReconciler{Client: k8s, Scheme: testScheme}
	sb := newScheduledBackup(ns, func(s *sambav1.SambaScheduledBackup) {
		s.Spec.Schedule = "0 0 1 1 *" // 1er janvier, minuit
	})
	if err := k8s.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	reconcileSSB(t, r, ns)

	if got := listScheduledBackupChildren(t, ns); len(got) != 0 {
		t.Fatalf("cron futur : attendu 0 backup, obtenu %d", len(got))
	}
	var cur sambav1.SambaScheduledBackup
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: "nightly"}, &cur); err != nil {
		t.Fatal(err)
	}
	if cur.Status.NextScheduleTime == nil {
		t.Errorf("NextScheduleTime devrait être publié même sans déclenchement")
	}
}

// Invalid cron: the controller does not error out (it waits for a spec fix) and creates nothing.
func TestScheduledBackupInvalidCron(t *testing.T) {
	ctx := context.Background()
	ns := newNamespace(t)
	r := &SambaScheduledBackupReconciler{Client: k8s, Scheme: testScheme}
	sb := newScheduledBackup(ns, func(s *sambav1.SambaScheduledBackup) {
		s.Spec.Schedule = "pas-un-cron"
		yes := true
		s.Spec.Immediate = &yes
	})
	if err := k8s.Create(ctx, sb); err != nil {
		t.Fatal(err)
	}
	reconcileSSB(t, r, ns) // ne doit pas renvoyer d'erreur

	if got := listScheduledBackupChildren(t, ns); len(got) != 0 {
		t.Fatalf("cron invalide : attendu 0 backup, obtenu %d", len(got))
	}
}
