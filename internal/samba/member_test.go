package samba

import (
	"strings"
	"testing"
)

func memberConf() MemberConf {
	return MemberConf{Realm: "CORP.EXAMPLE.ORG", Workgroup: "CORP", Profile: ProfileHardened,
		Shares: []ShareConf{{Name: "projets", Path: "/srv/projets", RWGroups: []string{"engineers"}, ROGroups: []string{"interns"}}}}
}

func TestRenderMemberBaselineAndShare(t *testing.T) {
	out, weak, err := RenderMember(memberConf())
	if err != nil || len(weak) != 0 {
		t.Fatalf("err=%v weak=%v", err, weak)
	}
	for _, want := range []string{
		"security = ADS", "kerberos method = secrets only", "idmap config CORP : backend = rid",
		"acl_xattr:security_acl_name = user.NTACL", "acl_xattr:ignore system acls = yes",
		"server smb encrypt = required", "server min protocol = SMB3_11",
		"[projets]", "path = /srv/projets", "read only = no",
		`valid users = @"engineers" @"interns"`, `write list = @"engineers"`, `read list = @"interns"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRenderMemberDeterministic(t *testing.T) {
	c := memberConf()
	c.Overrides = map[string]string{"log level": "1", "server string": "fs"}
	a, _, _ := RenderMember(c)
	for range 20 {
		b, _, _ := RenderMember(c)
		if a != b {
			t.Fatal("not deterministic")
		}
	}
}

func TestRenderMemberWeakeningAndImposed(t *testing.T) {
	c := memberConf()
	c.Overrides = map[string]string{"server smb encrypt": "desired"}
	_, weak, _ := RenderMember(c)
	if len(weak) != 1 || weak[0].Parameter != "server smb encrypt" {
		t.Fatalf("weak=%v", weak)
	}
	c.Overrides = map[string]string{"security": "user"}
	if _, _, err := RenderMember(c); err == nil {
		t.Fatal("overriding an imposed parameter must be rejected")
	}
}

func TestRenderMemberRejectsBadShareName(t *testing.T) {
	c := memberConf()
	c.Shares[0].Name = "a]\n[evil"
	if _, _, err := RenderMember(c); err == nil {
		t.Fatal("bad share name must be rejected")
	}
}

// TestRenderMemberRejectsInjection covers S-09: no user-controlled field may inject smb.conf lines or claim
// a reserved section.
func TestRenderMemberRejectsInjection(t *testing.T) {
	t.Run("reserved share names", func(t *testing.T) {
		for _, name := range []string{"global", "Global", "homes", "printers", "print$", "IPC$"} {
			c := memberConf()
			c.Shares[0].Name = name
			if _, _, err := RenderMember(c); err == nil {
				t.Errorf("reserved share name %q must be rejected", name)
			}
		}
	})
	t.Run("share path line break", func(t *testing.T) {
		c := memberConf()
		c.Shares[0].Path = "/srv/x\n\t[evil]\n\tpath = /etc"
		if _, _, err := RenderMember(c); err == nil {
			t.Error("share path with a line break must be rejected")
		}
	})
	t.Run("group token break-out", func(t *testing.T) {
		for _, g := range []string{"eng\"\n\tvalid users = everyone", "eng\nx", `a"b`} {
			c := memberConf()
			c.Shares[0].RWGroups = []string{g}
			if _, _, err := RenderMember(c); err == nil {
				t.Errorf("group name %q must be rejected", g)
			}
		}
	})
	t.Run("override key and value injection", func(t *testing.T) {
		for k, v := range map[string]string{
			"log level": "1\n[evil]\npath = /",
			"[evil]":    "x",
			"a=b":       "c",
			"guest ok":  "yes\r\ninclude = /tmp/x",
		} {
			c := memberConf()
			c.Overrides = map[string]string{k: v}
			if _, _, err := RenderMember(c); err == nil {
				t.Errorf("override %q=%q must be rejected", k, v)
			}
		}
	})
}

// TestWeakeningSynonymIsDetected covers S-09: a hardened parameter weakened under a known alias is still
// reported, not silently applied.
func TestWeakeningSynonymIsDetected(t *testing.T) {
	c := memberConf()
	c.Overrides = map[string]string{"min protocol": "NT1"} // alias of `server min protocol` (SMB3_11 hardened)
	_, weak, err := RenderMember(c)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	found := false
	for _, w := range weak {
		if w.Parameter == "server min protocol" {
			found = true
		}
	}
	if !found {
		t.Fatalf("weakening via the `min protocol` alias must be reported, got weak=%v", weak)
	}
}
