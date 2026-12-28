//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestJ3Hardened verifies the effects of the Hardened profile on the DC: a conforming client works and
// weak settings are refused. These are defensive checks (the server must reject weak access).
func TestJ3Hardened(t *testing.T) {
	s := NewSuite(t, "J3h")
	const realm = "J3H.CNDS.TEST"
	zone := strings.ToLower(realm)
	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, "J3H", func(d *sambav1.SambaDomain) {
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))
	s.WaitReady("corp", 5*time.Minute)
	d := s.Get("corp")
	s.StartToolbox(d.Status.DomainControllers[0].Address, realm)
	s.must(s.Kinit("Administrator@"+realm, s.AdminPassword(d)))
	dc := "dc-0." + zone

	t.Run("testparm-no-unknown-parameter", func(t *testing.T) {
		out, err := s.DCExec("corp-dc-0", nil, "testparm", "-s", "/etc/cnds/config/smb.conf")
		if err != nil {
			// The generated config is installed into the state dir at start; read the live one.
			out, err = s.DCExec("corp-dc-0", nil, "testparm", "-s")
		}
		if err != nil {
			t.Fatalf("testparm: %v\n%s", err, out)
		}
		for _, bad := range []string{"Unknown parameter", "Ignoring unknown parameter"} {
			if strings.Contains(out, bad) {
				t.Errorf("testparm reports %q:\n%s", bad, out)
			}
		}
	})

	t.Run("old-protocol-refused-smb3-accepted", func(t *testing.T) {
		// A client capped below SMB 3.1.1 must be refused by `server min protocol = SMB3_11`.
		out, err := s.TryToolbox("smbclient", "//"+dc+"/sysvol", "--use-kerberos=required",
			"--option=client max protocol=SMB2", "-c", "ls")
		if err == nil || !strings.Contains(out, "NT_STATUS_") {
			t.Fatalf("a client below SMB3 must be refused: %v\n%s", err, out)
		}
		// The same client at SMB 3.1.1 works.
		if out, err := s.TryToolbox("smbclient", "//"+dc+"/sysvol", "--use-kerberos=required",
			"--option=client max protocol=SMB3_11", "-c", "ls"); err != nil {
			t.Fatalf("SMB 3.1.1 must work: %v\n%s", err, out)
		}
	})

	base := "DC=j3h,DC=cnds,DC=test"
	t.Run("cleartext-simple-bind-refused", func(t *testing.T) {
		// A simple bind in the clear on port 389 must be refused (ldap server require strong auth = yes).
		pwFile := "/tmp/admin.pw"
		s.ToolboxStdin(s.AdminPassword(d), "sh", "-c", "umask 077; cat > "+pwFile)
		out, err := s.TryToolbox("ldapsearch", "-x", "-H", "ldap://"+dc, "-D", "Administrator@"+realm,
			"-y", pwFile, "-b", base, "-s", "base", "dn")
		if err == nil {
			t.Fatalf("cleartext simple bind must be refused:\n%s", out)
		}
		s.Toolbox("rm", "-f", pwFile)
	})

	t.Run("anonymous-enumeration-refused", func(t *testing.T) {
		// Anonymous users must not be able to list accounts (restrict anonymous = 2).
		out, _ := s.TryToolbox("rpcclient", "-U", "%", "-N", dc, "-c", "enumdomusers")
		if !strings.Contains(out, "NT_STATUS_") {
			t.Fatalf("anonymous enumeration must be refused, got:\n%s", out)
		}
	})

	t.Run("ntlm-refused-kerberos-accepted", func(t *testing.T) {
		pw := s.AdminPassword(d)
		// Same valid credentials: the NTLM path is refused, the Kerberos path works.
		out, err := s.TryToolbox("smbclient", "//"+dc+"/sysvol", "--use-kerberos=off",
			"-U", "Administrator%"+pw, "-c", "ls")
		if err == nil || !strings.Contains(out, "NT_STATUS_") {
			t.Fatalf("NTLM must be refused: %v\n%s", err, out)
		}
		s.must(s.Kinit("Administrator@"+realm, pw))
		if out, err := s.TryToolbox("smbclient", "//"+dc+"/sysvol", "--use-kerberos=required", "-c", "ls"); err != nil {
			t.Fatalf("Kerberos must work: %v\n%s", err, out)
		}
	})

	t.Run("weakening-override-reenables-and-flags", func(t *testing.T) {
		cur := s.Get("corp")
		cur.Spec.Security.Overrides = map[string]string{"ntlm auth": "ntlmv2-only"}
		s.must(env.Client.Update(s.ctx, cur))
		// The condition is raised and names the parameter.
		s.Eventually("SecurityProfileWeakened", 2*time.Minute, func() error {
			g := s.Get("corp")
			c := meta.FindStatusCondition(g.Status.Conditions, sambav1.ConditionSecurityProfileWeakened)
			if c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "ntlm auth") {
				return fmt.Errorf("condition not raised: %+v", c)
			}
			return nil
		})
		// The DC restarts to apply it; NTLM then works with valid credentials.
		pw := s.AdminPassword(d)
		s.Eventually("NTLM re-enabled", 3*time.Minute, func() error {
			out, err := s.TryToolbox("smbclient", "//"+dc+"/sysvol", "--use-kerberos=off", "-U", "Administrator%"+pw, "-c", "ls")
			if err != nil {
				return fmt.Errorf("NTLM still refused: %v %s", err, out)
			}
			return nil
		})
	})
}
