//go:build e2e

package e2e

import (
	"encoding/base64"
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

// TestGMSA covers SambaGMSA (V12-gmsa): the operator provisions a Group Managed Service
// Account on a Managed domain, enables it and authorizes a viewer. The account is a usable Kerberos identity
// — a Linux consumer exports a keytab and gets a TGT — with no Windows involved.
func TestGMSA(t *testing.T) {
	s := NewSuite(t, "GMSA")
	const realm = "GMSA.CNDS.TEST"
	const sam = "/var/lib/samba/private/sam.ldb"
	const pod = "corp-dc-0"
	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, "GMSA", func(d *sambav1.SambaDomain) {
		d.Spec.Management = sambav1.ManagementManaged
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))
	s.WaitReady("corp", 5*time.Minute)

	g := &sambav1.SambaGMSA{
		ObjectMeta: metav1.ObjectMeta{Name: "websvc", Namespace: s.NS},
		Spec: sambav1.SambaGMSASpec{
			DomainRef:      sambav1.LocalRef{Name: "corp"},
			AllowedViewers: []string{"Administrator"},
		},
	}
	s.must(env.Client.Create(s.ctx, g))

	s.Eventually("gMSA ready", 2*time.Minute, func() error {
		if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "websvc"}, g); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(g.Status.Conditions, "Ready") {
			if c := meta.FindStatusCondition(g.Status.Conditions, "Ready"); c != nil {
				return fmt.Errorf("%s: %s", c.Reason, c.Message)
			}
			return fmt.Errorf("not ready")
		}
		return nil
	})

	t.Run("account-created-and-authorized", func(t *testing.T) {
		if g.Status.SAMAccountName != "websvc$" {
			t.Fatalf("samAccountName = %q", g.Status.SAMAccountName)
		}
		// Enabled (userAccountControl without the ACCOUNTDISABLE 0x2 bit).
		uac, err := s.DCExec(pod, nil, "ldbsearch", "-H", sam, "(sAMAccountName=websvc$)", "userAccountControl")
		if err != nil || !strings.Contains(uac, "userAccountControl: 4096") {
			t.Fatalf("gMSA not enabled: %v\n%s", err, uac)
		}
		// The declared viewer may retrieve the password.
		show, err := s.DCExec(pod, nil, "samba-tool", "service-account", "group-msa-membership", "show", "-H", sam, "--name", "websvc")
		if err != nil || !strings.Contains(show, "CN=Administrator") {
			t.Fatalf("viewer not authorized: %v\n%s", err, show)
		}
	})

	t.Run("usable-kerberos-identity", func(t *testing.T) {
		// A Linux consumer turns the managed password into a keytab and authenticates as the account.
		out, err := s.DCExec(pod, nil, "sh", "-c",
			"rm -f /tmp/g.keytab; samba-tool domain exportkeytab /tmp/g.keytab --principal='websvc$' -H "+sam+" >/dev/null 2>&1; "+
				"export KRB5CCNAME=/tmp/gcc_gmsa; kinit -k -t /tmp/g.keytab 'websvc$@"+realm+"' && klist")
		if err != nil || !strings.Contains(out, "krbtgt/"+realm) {
			t.Fatalf("kinit as gMSA failed: %v\n%s", err, out)
		}
	})

	t.Run("keytab-provider-remote", func(t *testing.T) {
		// The operator deploys a provider that joins the domain (its machine account becomes an authorized
		// viewer), fetches the managed password over LDAP/GSSAPI, derives the keys and writes the keytab to
		// a Secret — the full remote path, no local sam.ldb and no Windows.
		d := &sambav1.SambaDomain{}
		s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp"}, d))
		s.must(env.Client.Create(s.ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "gmsa-join", Namespace: s.NS},
			Data:       map[string][]byte{"username": []byte("Administrator"), "password": []byte(s.AdminPassword(d))},
		}))
		appsvc := &sambav1.SambaGMSA{
			ObjectMeta: metav1.ObjectMeta{Name: "appsvc", Namespace: s.NS},
			Spec: sambav1.SambaGMSASpec{
				DomainRef: sambav1.LocalRef{Name: "corp"},
				Keytab: &sambav1.GMSAKeytabDelivery{
					JoinSecretRef:   corev1.LocalObjectReference{Name: "gmsa-join"},
					JoinUsernameKey: "username", JoinPasswordKey: "password",
					Scheduling: sambav1.SchedulingSpec{Affinity: Affinity()},
				},
			},
		}
		s.must(env.Client.Create(s.ctx, appsvc))

		sec := &corev1.Secret{}
		s.Eventually("keytab delivered to Secret", 5*time.Minute, func() error {
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "appsvc-keytab"}, sec); err != nil {
				return err
			}
			if len(sec.Data["krb5.keytab"]) == 0 {
				return fmt.Errorf("keytab not written yet")
			}
			return nil
		})

		// The delivered keytab authenticates as the gMSA: write it into a pod and kinit -k -> TGT.
		b64 := base64.StdEncoding.EncodeToString(sec.Data["krb5.keytab"])
		out, err := s.DCExec(pod, nil, "sh", "-c",
			"echo "+b64+" | base64 -d > /tmp/appsvc.keytab; export KRB5CCNAME=/tmp/acc; "+
				"kinit -k -t /tmp/appsvc.keytab 'appsvc$@"+realm+"' && klist")
		if err != nil || !strings.Contains(out, "krbtgt/"+realm) {
			t.Fatalf("delivered gMSA keytab did not yield a TGT: %v\n%s", err, out)
		}
		s.must(env.Client.Delete(s.ctx, appsvc))
	})

	t.Run("deletion-removes-account", func(t *testing.T) {
		s.must(env.Client.Delete(s.ctx, g))
		s.Eventually("gMSA gone", 2*time.Minute, func() error {
			if s.Exists(&sambav1.SambaGMSA{}, "websvc") {
				return fmt.Errorf("resource present")
			}
			out, _ := s.DCExec(pod, nil, "ldbsearch", "-H", sam, "(sAMAccountName=websvc$)", "dn")
			if strings.Contains(out, "dn: CN=websvc") {
				return fmt.Errorf("account still present")
			}
			return nil
		})
	})
}
