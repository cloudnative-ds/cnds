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

// TestJ3External exercises SambaFileServer.spec.externalDomain: a file server joins a domain by
// credentials from a Secret, not a local SambaDomain. A second cnds domain plays the external one.
func TestJ3External(t *testing.T) {
	s := NewSuite(t, "J3External")
	const realm = "EXT.CNDS.TEST"
	zone := strings.ToLower(realm)

	// The "external" domain (managed by the operator here, but the file server treats it as foreign).
	s.must(env.Client.Create(s.ctx, s.Domain("extdom", realm, "EXT", func(d *sambav1.SambaDomain) {
		d.Spec.Management = sambav1.ManagementManaged
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))
	s.WaitReady("extdom", 5*time.Minute)
	ext := s.Get("extdom")
	dcAddr := ext.Status.DomainControllers[0].Address
	adminPw := s.AdminPassword(ext)

	// A user and a group in the external domain.
	s.must(env.Client.Create(s.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-pw", Namespace: s.NS},
		Data: map[string][]byte{"password": []byte("Pw-alice-" + randHex(6) + "-aA1")}}))
	s.must(env.Client.Create(s.ctx, &sambav1.SambaUser{ObjectMeta: metav1.ObjectMeta{Name: "alice", Namespace: s.NS},
		Spec: sambav1.SambaUserSpec{DomainRef: sambav1.LocalRef{Name: "extdom"}, SAMAccountName: "alice",
			PasswordSecretRef: sambav1.SecretKeyRef{Name: "alice-pw"}}}))
	s.must(env.Client.Create(s.ctx, &sambav1.SambaGroup{ObjectMeta: metav1.ObjectMeta{Name: "engineers", Namespace: s.NS},
		Spec: sambav1.SambaGroupSpec{DomainRef: sambav1.LocalRef{Name: "extdom"}, Name: "engineers",
			Members: []sambav1.GroupMember{{Kind: "SambaUser", Name: "alice"}}}}))
	s.waitUserReady("alice")
	s.waitGroupReady("engineers")

	// Join credentials in a Secret (the external domain's admin), consumed once.
	s.must(env.Client.Create(s.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "ext-join", Namespace: s.NS},
		Data: map[string][]byte{"username": []byte("Administrator"), "password": []byte(adminPw)}}))

	// The file server joins via externalDomain (no domainRef).
	fs := &sambav1.SambaFileServer{ObjectMeta: metav1.ObjectMeta{Name: "files", Namespace: s.NS},
		Spec: sambav1.SambaFileServerSpec{
			ExternalDomain: &sambav1.ExternalDomainSpec{
				Realm: realm, NetbiosName: "EXT", DCAddresses: []string{dcAddr},
				JoinSecretRef: corev1.LocalObjectReference{Name: "ext-join"},
			},
			Network:    sambav1.NetworkSpec{DCAddressing: sambav1.AddressingClusterIP},
			Scheduling: sambav1.SchedulingSpec{Affinity: Affinity()},
			Shares: []sambav1.ShareSpec{{Name: "projets",
				ReadWriteGroups: []sambav1.GroupRef{{Name: "engineers"}}}},
		}}
	s.must(env.Client.Create(s.ctx, fs))

	t.Run("joins-external-domain", func(t *testing.T) {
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
			t.Fatal("file server must be Joined to the external domain")
		}
	})

	t.Run("share-works-against-external-domain", func(t *testing.T) {
		s.StartToolbox(dcAddr, realm)
		ap := s.secretValue("alice-pw")
		s.must(s.Kinit("alice@"+realm, ap))
		share := "//files." + zone + "/projets"
		s.Eventually("alice writes via external-domain file server", 2*time.Minute, func() error {
			s.Toolbox("sh", "-c", "echo ext-ok > /tmp/a.txt")
			if out, err := s.TryToolbox("smbclient", share, "--use-kerberos=required", "-c", "put /tmp/a.txt doc.txt"); err != nil {
				return fmt.Errorf("put: %v %s", err, out)
			}
			out, err := s.TryToolbox("smbclient", share, "--use-kerberos=required", "-c", "get doc.txt /tmp/r.txt")
			if err != nil {
				return fmt.Errorf("get: %v %s", err, out)
			}
			if strings.TrimSpace(s.Toolbox("cat", "/tmp/r.txt")) != "ext-ok" {
				return fmt.Errorf("content mismatch")
			}
			return nil
		})
	})
}
