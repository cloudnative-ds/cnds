//go:build e2e

package e2e

import (
	"fmt"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestRestore covers the orchestrated disaster-recovery restore end to end: a SambaDomainRestore
// is the single trigger. Provision a domain + a user → back it up (data + restore kit) → delete the whole
// domain and its objects (simulate loss) → apply a SambaDomainRestore → the operator recreates the DC under
// its ORIGINAL name via a temporary DC (RestoreTemp → JoinFinal → Replicate → TransferFSMO → VerifyFinal →
// DemoteTemp), then re-applies the domain's objects from the kit. Asserts the final state: the domain is
// back under its original name holding all FSMO roles, the temporary DC is gone, and the user is restored.
func TestRestore(t *testing.T) {
	s := NewSuite(t, "Restore")
	const realm = "RST.CNDS.TEST"
	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, "RST", func(d *sambav1.SambaDomain) {
		d.Spec.Management = sambav1.ManagementManaged
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))
	s.WaitReady("corp", 5*time.Minute)

	// A user, so the restore kit has an object to re-apply.
	s.must(env.Client.Create(s.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-pw", Namespace: s.NS},
		Data: map[string][]byte{"password": []byte("Pw-alice-" + randHex(6) + "-aA1")}}))
	s.must(env.Client.Create(s.ctx, &sambav1.SambaUser{ObjectMeta: metav1.ObjectMeta{Name: "alice", Namespace: s.NS},
		Spec: sambav1.SambaUserSpec{DomainRef: sambav1.LocalRef{Name: "corp"}, SAMAccountName: "alice",
			PasswordSecretRef: sambav1.SecretKeyRef{Name: "alice-pw"}}}))
	s.waitUserReady("alice")

	// Backup with the restore kit (default include = Data + Manifests).
	bk := &sambav1.SambaDomainBackup{ObjectMeta: metav1.ObjectMeta{Name: "bk", Namespace: s.NS},
		Spec: sambav1.SambaDomainBackupSpec{DomainRef: sambav1.LocalRef{Name: "corp"},
			Storage: sambav1.StorageSpec{StorageClassName: ptrTo("ceph-block-3r")}}}
	s.must(env.Client.Create(s.ctx, bk))
	s.Eventually("backup Completed", 5*time.Minute, func() error {
		if err := env.Client.Get(s.ctx, client.ObjectKeyFromObject(bk), bk); err != nil {
			return err
		}
		c := meta.FindStatusCondition(bk.Status.Conditions, sambav1.BackupConditionCompleted)
		if c == nil || c.Status != metav1.ConditionTrue {
			if c != nil && c.Reason == sambav1.ReasonBackupFailed {
				t.Fatalf("backup failed: %s", c.Message)
			}
			return fmt.Errorf("not completed")
		}
		return nil
	})

	// Simulate disaster: the domain and its objects are gone (the backup PVC + kit, owned by the backup, survive).
	s.must(env.Client.Delete(s.ctx, &sambav1.SambaUser{ObjectMeta: metav1.ObjectMeta{Name: "alice", Namespace: s.NS}}))
	s.must(env.Client.Delete(s.ctx, s.Get("corp")))
	s.Eventually("domain gone", 3*time.Minute, func() error {
		if s.Exists(&sambav1.SambaDomain{}, "corp") {
			return fmt.Errorf("corp still present")
		}
		return nil
	})

	sdr := &sambav1.SambaDomainRestore{ObjectMeta: metav1.ObjectMeta{Name: "r1", Namespace: s.NS},
		Spec: sambav1.SambaDomainRestoreSpec{
			Source:    sambav1.RestoreSpec{BackupRef: &sambav1.LocalRef{Name: "bk"}},
			RequestID: "1",
		}}
	s.must(env.Client.Create(s.ctx, sdr))

	t.Run("recreates-domain-under-original-name", func(t *testing.T) {
		s.Eventually("restore Completed", 18*time.Minute, func() error {
			if err := env.Client.Get(s.ctx, client.ObjectKeyFromObject(sdr), sdr); err != nil {
				return err
			}
			for _, st := range sdr.Status.Steps {
				if st.State == sambav1.StepFailed {
					t.Fatalf("step %s failed: %s", st.Name, st.Message)
				}
			}
			if sdr.Status.Phase != sambav1.RestorePhaseCompleted {
				return fmt.Errorf("phase=%s", sdr.Status.Phase)
			}
			return nil
		})

		// After the demote the final DC's status settles (reachability + FSMO ownership refresh), so poll.
		s.Eventually("final DC healthy under original name with all FSMO roles", 5*time.Minute, func() error {
			d := s.Get("corp")
			if len(d.Spec.DCs) != 1 || d.Spec.DCs[0].Name != "dc" {
				return fmt.Errorf("expected only the final set 'dc', got %+v", d.Spec.DCs)
			}
			var final *sambav1.DomainControllerStatus
			for i := range d.Status.DomainControllers {
				if d.Status.DomainControllers[i].Name == "corp-dc-0" {
					final = &d.Status.DomainControllers[i]
				}
			}
			if final == nil || !final.Reachable {
				return fmt.Errorf("corp-dc-0 not reachable: %+v", d.Status.DomainControllers)
			}
			for _, role := range []string{"schema", "naming", "pdc", "rid", "infrastructure", "domaindns", "forestdns"} {
				if !contains(final.FSMORoles, role) {
					return fmt.Errorf("final DC missing FSMO role %q: %v", role, final.FSMORoles)
				}
			}
			return nil
		})
		// The user object was re-applied from the restore kit.
		s.Eventually("user alice restored", 3*time.Minute, func() error {
			u := &sambav1.SambaUser{}
			if err := env.Client.Get(s.ctx, client.ObjectKey{Namespace: s.NS, Name: "alice"}, u); err != nil {
				return err
			}
			return nil
		})
	})
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
