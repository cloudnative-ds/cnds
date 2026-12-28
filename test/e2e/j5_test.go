//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestJ5 covers backup and restore end to end (spec §6 J5): a backup completes, and a domain restored from it
// keeps the same domainSID, a user that existed before authenticates, SYSVOL (a GPO) comes back, and the
// restored DC repairs its own DNS — it registers its A/SRV, its machine account authenticates, and no record
// still names the old DC (regression test for the online-restore DNS fix).
func TestJ5(t *testing.T) {
	s := NewSuite(t, "J5")
	const realm = "J5.CNDS.TEST"
	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, "J5", func(d *sambav1.SambaDomain) {
		d.Spec.Management = sambav1.ManagementManaged
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))
	s.WaitReady("corp", 5*time.Minute)
	originalSID := s.Get("corp").Status.DomainSID
	if originalSID == "" {
		t.Fatal("no domainSID")
	}

	// A user created before the backup.
	probePw := "Probe-" + randHex(8) + "-aA1"
	s.must(env.Client.Create(s.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "probe-pw", Namespace: s.NS},
		Data: map[string][]byte{"password": []byte(probePw)}}))
	s.must(env.Client.Create(s.ctx, &sambav1.SambaUser{ObjectMeta: metav1.ObjectMeta{Name: "probe", Namespace: s.NS},
		Spec: sambav1.SambaUserSpec{DomainRef: sambav1.LocalRef{Name: "corp"}, SAMAccountName: "probe",
			PasswordSecretRef: sambav1.SecretKeyRef{Name: "probe-pw"}}}))
	s.waitUserReady("probe")

	// A GPO created before the backup, to prove SYSVOL (not only the AD database) is restored.
	s.must(env.Client.Create(s.ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "j5-pol", Namespace: s.NS},
		Data: map[string]string{"policy.json": `[{"keyname":"Software\\Policies\\Samba\\j5","valuename":"K","class":"MACHINE","type":"REG_SZ","data":"v"}]`}}))
	gp := &sambav1.SambaGroupPolicy{ObjectMeta: metav1.ObjectMeta{Name: "j5gpo", Namespace: s.NS},
		Spec: sambav1.SambaGroupPolicySpec{DomainRef: sambav1.LocalRef{Name: "corp"}, DisplayName: "j5",
			Registry: &sambav1.RegistrySource{ConfigMapRef: corev1.LocalObjectReference{Name: "j5-pol"}}}}
	s.must(env.Client.Create(s.ctx, gp))
	var gpoGUID string
	s.Eventually("GPO built", 2*time.Minute, func() error {
		s.must(env.Client.Get(s.ctx, client.ObjectKeyFromObject(gp), gp))
		if gp.Status.GUID == "" {
			return fmt.Errorf("no GUID yet")
		}
		gpoGUID = gp.Status.GUID
		return nil
	})

	b := &sambav1.SambaDomainBackup{ObjectMeta: metav1.ObjectMeta{Name: "b1", Namespace: s.NS},
		Spec: sambav1.SambaDomainBackupSpec{DomainRef: sambav1.LocalRef{Name: "corp"},
			Storage: sambav1.StorageSpec{StorageClassName: ptrTo("ceph-block-3r")}}}

	t.Run("backup-completes", func(t *testing.T) {
		s.must(env.Client.Create(s.ctx, b))
		s.Eventually("backup Completed", 5*time.Minute, func() error {
			if err := env.Client.Get(s.ctx, client.ObjectKeyFromObject(b), b); err != nil {
				return err
			}
			c := meta.FindStatusCondition(b.Status.Conditions, sambav1.BackupConditionCompleted)
			if c == nil || c.Status != metav1.ConditionTrue {
				if c != nil && c.Reason == sambav1.ReasonBackupFailed {
					t.Fatalf("backup failed: %s", c.Message)
				}
				return fmt.Errorf("not completed")
			}
			return nil
		})
		if b.Status.DomainSID != originalSID || b.Status.FileName == "" || b.Status.ClaimName == "" {
			t.Fatalf("backup status: %+v", b.Status)
		}
	})

	t.Run("restore-kit-captured", func(t *testing.T) {
		// The default backup also captures the declarative state: a neat manifests bundle and a
		// ready-to-apply restore domain, in the kit ConfigMap the Job uploaded/staged.
		cm := &corev1.ConfigMap{}
		s.must(env.Client.Get(s.ctx, client.ObjectKey{Namespace: s.NS, Name: "b1-kit"}, cm))
		manifests := cm.Data["b1-manifests.yaml"]
		for _, want := range []string{"kind: SambaDomain", "name: corp", "kind: SambaGroupPolicy", "j5gpo"} {
			if !strings.Contains(manifests, want) {
				t.Errorf("manifests.yaml missing %q:\n%s", want, manifests)
			}
		}
		for _, runtime := range []string{"status:", "managedFields", "resourceVersion", "uid:"} {
			if strings.Contains(manifests, runtime) {
				t.Errorf("manifests.yaml is not neat, contains %q", runtime)
			}
		}
		if restore := cm.Data["b1-restore.yaml"]; !strings.Contains(restore, "restore:") || !strings.Contains(restore, "fromPVC") {
			t.Errorf("restore.yaml lacks restore.fromPVC:\n%s", restore)
		}
	})

	t.Run("restore-keeps-sid-and-user", func(t *testing.T) {
		// Disaster recovery: the original domain is gone, a new one is restored from the archive.
		s.must(env.Client.Delete(s.ctx, s.Get("corp")))
		s.Eventually("original domain gone", 3*time.Minute, func() error {
			if s.Exists(&sambav1.SambaDomain{}, "corp") {
				return fmt.Errorf("corp still present")
			}
			return nil
		})
		restored := s.Domain("restored", realm, "J5", func(d *sambav1.SambaDomain) {
			d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
			d.Spec.Restore = &sambav1.RestoreSpec{BackupRef: &sambav1.LocalRef{Name: "b1"}}
		})
		s.must(env.Client.Create(s.ctx, restored))
		s.WaitReady("restored", 5*time.Minute)
		got := s.Get("restored").Status.DomainSID
		if got != originalSID {
			t.Fatalf("restored domainSID %s, want %s", got, originalSID)
		}
		// The user that existed before the backup authenticates against the restored domain.
		s.StartToolbox(s.Get("restored").Status.DomainControllers[0].Address, realm)
		s.Eventually("restored user authenticates", 2*time.Minute, func() error {
			return s.Kinit("probe@"+realm, probePw)
		})
		// SYSVOL came back too: the GPO built before the backup is present on the restored DC.
		pol := "/var/lib/samba/sysvol/" + strings.ToLower(realm) + "/Policies/" + gpoGUID + "/Machine/Registry.pol"
		s.Eventually("GPO present in restored SYSVOL", 2*time.Minute, func() error {
			out, err := s.DCExec("restored-rdc-0", nil, "sh", "-c", "head -c4 "+pol)
			if err != nil || !strings.HasPrefix(out, "PReg") {
				return fmt.Errorf("Registry.pol %q: %v", out, err)
			}
			return nil
		})
	})

	t.Run("restored-dc-dns-self-heals", func(t *testing.T) {
		// The online restore strips the old DC's DNS and leaves the zone without an NS, so the restored DC
		// cannot register its DNS nor authenticate its machine account on its own. The operator repairs it
		// (clean krb5 + apex seed) and the DC image ships nsupdate, so samba_dnsupdate then self-registers.
		const dc, zone = "restored-rdc-0", "j5.cnds.test"
		s.Eventually("restored DC self-registered DNS (machine auth + its own SRV)", 4*time.Minute, func() error {
			if out, err := s.DCExec(dc, nil, "net", "ads", "testjoin"); err != nil || !strings.Contains(out, "Join is OK") {
				return fmt.Errorf("testjoin: %q %v", strings.TrimSpace(out), err)
			}
			srv, _ := s.DCExec(dc, nil, "host", "-t", "SRV", "_ldap._tcp."+zone, "127.0.0.1")
			if !strings.Contains(srv, "rdc-0."+zone) {
				return fmt.Errorf("SRV _ldap._tcp lacks the restored DC: %s", strings.TrimSpace(srv))
			}
			return nil
		})
		// The old DC is gone from DNS, and the SOA now names the restored DC. Match the old name as a whole
		// label (leading space): the restored set is "rdc-0", whose tail would falsely match a bare "dc-0.".
		if srv, _ := s.DCExec(dc, nil, "host", "-t", "SRV", "_ldap._tcp."+zone, "127.0.0.1"); strings.Contains(srv, " dc-0."+zone) {
			t.Errorf("SRV _ldap._tcp still names the old dc-0: %s", strings.TrimSpace(srv))
		}
		if soa, _ := s.DCExec(dc, nil, "host", "-t", "SOA", zone, "127.0.0.1"); !strings.Contains(soa, "rdc-0."+zone) {
			t.Errorf("SOA mname is not the restored DC: %s", strings.TrimSpace(soa))
		}
	})
}
