package directory

import "testing"

func TestSplitDN(t *testing.T) {
	got := SplitDN(`CN=NTDS Settings,CN=DC-0,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=e2e,DC=example,DC=org`)
	if len(got) != 9 {
		t.Fatalf("SplitDN parts = %d, want 9 (%v)", len(got), got)
	}
	if got[0] != "CN=NTDS Settings" || got[1] != "CN=DC-0" {
		t.Fatalf("SplitDN[0,1] = %q,%q", got[0], got[1])
	}
	// escaped comma stays in the component
	esc := SplitDN(`CN=a\,b,DC=x`)
	if len(esc) != 2 || esc[0] != `CN=a\,b` {
		t.Fatalf("escaped comma split wrong: %v", esc)
	}
}

func TestNTDSServerCN(t *testing.T) {
	cases := map[string]string{
		`CN=NTDS Settings,CN=DC-0,CN=Servers,CN=Sites,CN=Configuration,DC=e2e`: "DC-0",
		`CN=NTDS Settings,CN=PINNED2-0,CN=Servers`:                             "PINNED2-0",
		``:                 "",
		`CN=NTDS Settings`: "",
	}
	for dn, want := range cases {
		if got := ntdsServerCN(dn); got != want {
			t.Errorf("ntdsServerCN(%q) = %q, want %q", dn, got, want)
		}
	}
}

func TestBehaviorVersionLabel(t *testing.T) {
	cases := map[int]string{0: "2000", 2: "2003", 3: "2008", 4: "2008_R2", 5: "2012", 6: "2012_R2", 7: "2016", 99: "99"}
	for v, want := range cases {
		if got := behaviorVersionLabel(v); got != want {
			t.Errorf("behaviorVersionLabel(%d) = %q, want %q", v, got, want)
		}
	}
}

func TestNewLDAPISocketURL(t *testing.T) {
	a := NewLDAPI("/var/lib/samba/private/sam.ldb", 0)
	want := "ldapi://" + "%2Fvar%2Flib%2Fsamba%2Fprivate%2Fldap_priv%2Fldapi"
	if a.socketURL != want {
		t.Fatalf("socketURL = %q, want %q", a.socketURL, want)
	}
	if a.timeout == 0 {
		t.Fatalf("timeout should default to non-zero")
	}
}
