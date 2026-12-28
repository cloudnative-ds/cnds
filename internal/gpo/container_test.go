package gpo

import "testing"

func TestGUID(t *testing.T) {
	g, err := NewGUID()
	if err != nil || !ValidGUID(g) {
		t.Fatalf("guid %q err %v", g, err)
	}
	if ValidGUID("{bad}") || ValidGUID("no-braces") {
		t.Fatal("invalid guids accepted")
	}
}

func TestVersionPack(t *testing.T) {
	if Version(2, 3) != 0x00020003 {
		t.Fatalf("version = %x", Version(2, 3))
	}
}

func TestFileSysPathAndLink(t *testing.T) {
	g := "{39B5F444-2B8D-4406-BDB8-0B6489856E51}"
	if FileSysPath("GPO.EXAMPLE.ORG", g) != `\\gpo.example.org\SysVol\gpo.example.org\Policies\`+g {
		t.Fatal(FileSysPath("GPO.EXAMPLE.ORG", g))
	}
	if GPLink(g, "DC=gpo,DC=example,DC=org") != "[LDAP://CN="+g+",CN=Policies,CN=System,DC=gpo,DC=example,DC=org;0]" {
		t.Fatal("gplink")
	}
}

func TestAddLDIF(t *testing.T) {
	ldif := AddLDIF("{G}", "my policy", "DC=x", "X.ORG", Version(0, 1))
	for _, want := range []string{"objectClass: groupPolicyContainer", "gPCFunctionalityVersion: 2", "versionNumber: 1", "CN=User,CN={G}", "CN=Machine,CN={G}"} {
		if !contains(ldif, want) {
			t.Errorf("missing %q in:\n%s", want, ldif)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
