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
	"k8s.io/apimachinery/pkg/types"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestJ3 covers the file server part of J3: an SMB member server with group-scoped shares.
func TestJ3(t *testing.T) {
	s := NewSuite(t, "J3")
	const realm = "J3.CNDS.TEST"
	zone := strings.ToLower(realm)
	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, "J3", func(d *sambav1.SambaDomain) {
		d.Spec.Management = sambav1.ManagementManaged
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))
	s.WaitReady("corp", 5*time.Minute)
	d := s.Get("corp")
	password := s.AdminPassword(d)
	s.StartToolbox(d.Status.DomainControllers[0].Address, realm)
	s.must(s.Kinit("Administrator@"+realm, password))

	// Two users, two groups.
	for _, u := range []string{"alice", "bob"} {
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: u + "-pw", Namespace: s.NS},
			Data: map[string][]byte{"password": []byte("Pw-" + u + "-" + randHex(6) + "-aA1")}}
		s.must(env.Client.Create(s.ctx, sec))
		s.must(env.Client.Create(s.ctx, &sambav1.SambaUser{ObjectMeta: metav1.ObjectMeta{Name: u, Namespace: s.NS},
			Spec: sambav1.SambaUserSpec{DomainRef: sambav1.LocalRef{Name: "corp"}, SAMAccountName: u,
				PasswordSecretRef: sambav1.SecretKeyRef{Name: u + "-pw"}}}))
	}
	mkGroup := func(name, member string) {
		s.must(env.Client.Create(s.ctx, &sambav1.SambaGroup{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: s.NS},
			Spec: sambav1.SambaGroupSpec{DomainRef: sambav1.LocalRef{Name: "corp"}, Name: name,
				Members: []sambav1.GroupMember{{Kind: "SambaUser", Name: member}}}}))
	}
	mkGroup("engineers", "alice")
	mkGroup("interns", "bob")
	for _, n := range []string{"alice", "bob"} {
		s.waitUserReady(n)
	}
	for _, g := range []string{"engineers", "interns"} {
		s.waitGroupReady(g)
	}

	// The file server: one share, engineers read-write, interns read-only. ClusterIP for an in-cluster lab.
	fs := &sambav1.SambaFileServer{ObjectMeta: metav1.ObjectMeta{Name: "files", Namespace: s.NS},
		Spec: sambav1.SambaFileServerSpec{
			DomainRef:  &sambav1.LocalRef{Name: "corp"},
			Network:    sambav1.NetworkSpec{DCAddressing: sambav1.AddressingClusterIP},
			Scheduling: sambav1.SchedulingSpec{Affinity: Affinity()},
			Shares: []sambav1.ShareSpec{{Name: "projets",
				ReadWriteGroups: []sambav1.GroupRef{{Name: "engineers"}},
				ReadOnlyGroups:  []sambav1.GroupRef{{Name: "interns"}}}},
		}}
	s.must(env.Client.Create(s.ctx, fs))

	t.Run("fileserver-ready-and-joined", func(t *testing.T) {
		s.Eventually("file server Ready", 5*time.Minute, func() error {
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "files"}, fs); err != nil {
				return err
			}
			if !meta.IsStatusConditionTrue(fs.Status.Conditions, "Ready") {
				c := meta.FindStatusCondition(fs.Status.Conditions, "Ready")
				if c != nil {
					return fmt.Errorf("%s: %s", c.Reason, c.Message)
				}
				return fmt.Errorf("no Ready condition")
			}
			return nil
		})
		if !meta.IsStatusConditionTrue(fs.Status.Conditions, sambav1.FileServerConditionJoined) {
			t.Fatal("file server must be Joined")
		}
		// The machine account exists in the directory.
		s.must(s.Kinit("Administrator@"+realm, password))
		if dns := s.ldapDNs(zone, "DC=j3,DC=cnds,DC=test", "(sAMAccountName=FILES$)"); len(dns) != 1 {
			t.Fatalf("machine account FILES$ not found: %v", dns)
		}
	})

	share := "//files." + zone + "/projets"

	t.Run("fileserver-unprivileged", func(t *testing.T) {
		out, err := s.DCExec("corp-fs-files-0", nil, "grep", "CapEff", "/proc/1/status")
		// The container PID 1 is the agent; its effective caps are the 7.
		if err != nil || !strings.Contains(out, "00000000000004eb") {
			t.Fatalf("file server must be unprivileged: %v %s", err, out)
		}
	})

	t.Run("read-write-group-writes", func(t *testing.T) {
		ap := s.secretValue("alice-pw")
		s.must(s.Kinit("alice@"+realm, ap))
		s.Eventually("alice writes and reads back", 2*time.Minute, func() error {
			s.Toolbox("sh", "-c", "echo contenu-alice > /tmp/a.txt")
			out, err := s.TryToolbox("smbclient", share, "--use-kerberos=required", "-c", "put /tmp/a.txt doc.txt")
			if err != nil {
				return fmt.Errorf("put: %v %s", err, out)
			}
			out, err = s.TryToolbox("smbclient", share, "--use-kerberos=required", "-c", "get doc.txt /tmp/r.txt")
			if err != nil {
				return fmt.Errorf("get: %v %s", err, out)
			}
			if got := strings.TrimSpace(s.Toolbox("cat", "/tmp/r.txt")); got != "contenu-alice" {
				return fmt.Errorf("read back %q", got)
			}
			return nil
		})
	})

	t.Run("read-only-group-reads-not-writes", func(t *testing.T) {
		bp := s.secretValue("bob-pw")
		s.must(s.Kinit("bob@"+realm, bp))
		out, err := s.TryToolbox("smbclient", share, "--use-kerberos=required", "-c", "get doc.txt /tmp/b.txt")
		if err != nil || strings.TrimSpace(s.Toolbox("cat", "/tmp/b.txt")) != "contenu-alice" {
			t.Fatalf("interns must read: %v %s", err, out)
		}
		s.Toolbox("sh", "-c", "echo nope > /tmp/n.txt")
		out, err = s.TryToolbox("smbclient", share, "--use-kerberos=required", "-c", "put /tmp/n.txt n.txt")
		if err == nil || !strings.Contains(out, "NT_STATUS_ACCESS_DENIED") {
			t.Fatalf("interns write must be denied: %v %s", err, out)
		}
	})

	t.Run("file-survives-pod-restart", func(t *testing.T) {
		pod := &corev1.Pod{}
		s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp-fs-files-0"}, pod))
		s.must(env.Client.Delete(s.ctx, pod))
		s.Eventually("file server pod back", 3*time.Minute, func() error {
			p := &corev1.Pod{}
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp-fs-files-0"}, p); err != nil {
				return err
			}
			if p.UID == pod.UID {
				return fmt.Errorf("old pod")
			}
			for _, c := range p.Status.Conditions {
				if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
					return nil
				}
			}
			return fmt.Errorf("not ready")
		})
		ap := s.secretValue("alice-pw")
		s.must(s.Kinit("alice@"+realm, ap))
		s.Eventually("file still there", 2*time.Minute, func() error {
			out, err := s.TryToolbox("smbclient", share, "--use-kerberos=required", "-c", "get doc.txt /tmp/s.txt")
			if err != nil {
				return fmt.Errorf("%v %s", err, out)
			}
			if strings.TrimSpace(s.Toolbox("cat", "/tmp/s.txt")) != "contenu-alice" {
				return fmt.Errorf("content lost")
			}
			return nil
		})
	})
}
