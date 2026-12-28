package directory

import (
	"encoding/base64"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../samba/testdata/samba-4.24.7/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseLDIFRealOutput(t *testing.T) {
	es, err := ParseLDIF(fixture(t, "ldbsearch-guid-base.txt"))
	if err != nil || len(es) != 1 {
		t.Fatalf("entries=%d err=%v", len(es), err)
	}
	e := es[0]
	if e.DN != "CN=Administrator,CN=Users,DC=j1,DC=cnds,DC=test" || e.First("userAccountControl") != "512" {
		t.Fatalf("entry %+v", e)
	}
	if len(e.Attrs["memberof"]) != 5 {
		t.Fatalf("memberOf = %v", e.Attrs["memberof"])
	}
}

func TestParseLDIFBase64AndFolding(t *testing.T) {
	out := "# record 1\ndn:: " + base64.StdEncoding.EncodeToString([]byte("CN=é,DC=x")) +
		"\ndescription: a long\n  value\nmail:: " + base64.StdEncoding.EncodeToString([]byte("a@b")) + "\n\n# returned 1 records\n"
	es, err := ParseLDIF(out)
	if err != nil || len(es) != 1 {
		t.Fatal(err)
	}
	if es[0].DN != "CN=é,DC=x" || es[0].First("description") != "a long value" || es[0].First("mail") != "a@b" {
		t.Fatalf("%+v", es[0])
	}
}

func TestLDIFValuesAreBase64NoInjection(t *testing.T) {
	ldif := NewModify("CN=u,DC=x", Change{Op: "replace", Attr: "description", Values: []string{"x\nadd: member\nmember: CN=Domain Admins"}})
	for l := range strings.SplitSeq(strings.TrimSpace(ldif), "\n") {
		if strings.HasPrefix(l, "member") {
			t.Fatalf("injected line %q in:\n%s", l, ldif)
		}
	}
	es, _ := ParseLDIF(strings.Replace(ldif, "changetype: modify\nreplace: description\n", "", 1))
	if es[0].First("description") != "x\nadd: member\nmember: CN=Domain Admins" {
		t.Fatal("value must round-trip")
	}
}

func TestUnicodePwd(t *testing.T) {
	got := UnicodePwd("aB1")
	want := "\"\x00a\x00B\x001\x00\"\x00"
	if got != want {
		t.Fatalf("%q", got)
	}
}

func TestEscape(t *testing.T) {
	if EscapeRDN(`a,b+c=d "e"`) != `a\,b\+c\=d \"e\"` || EscapeRDN(" x ") != `\ x\ ` {
		t.Fatalf("%q", EscapeRDN(`a,b+c=d "e"`))
	}
	if EscapeFilter(`a*(b)\`) != `a\2a\28b\29\5c` {
		t.Fatal(EscapeFilter(`a*(b)\`))
	}
}

func TestParseQueryRealOutput(t *testing.T) {
	out := fixture(t, "dns-query-types.txt")
	section := func(name string) string {
		i := strings.Index(out, "### "+name)
		j := strings.Index(out[i+1:], "###")
		if j < 0 {
			return out[i:]
		}
		return out[i : i+1+j]
	}
	cases := map[string][]string{
		"multi A":       {"192.0.2.11", "192.0.2.12"},
		"v6 AAAA":       {"2001:db8::1"},
		"alias CNAME":   {"dc-0.j1.cnds.test"},
		"_svc._tcp SRV": {"dc-0.j1.cnds.test 443 0 100"},
		"txt2 TXT":      {"hello world"},
	}
	for q, want := range cases {
		typ := strings.Fields(q)[1]
		if got := ParseQuery(section(q), typ); !slices.Equal(got, want) {
			t.Errorf("%s: got %v want %v", q, got, want)
		}
	}
	for typ, pair := range map[string][2]string{
		"AAAA": {"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		"SRV":  {"DC-0.J1.cnds.test. 443 0 100", "dc-0.j1.cnds.test 443 0 100"},
	} {
		if Normalize(typ, pair[0]) != pair[1] {
			t.Errorf("Normalize(%s, %s) = %s", typ, pair[0], Normalize(typ, pair[0]))
		}
	}
}

func TestValidGUID(t *testing.T) {
	if !validGUID("e150c96a-37ef-4b31-b64a-62cae092e743") || validGUID("x>,CN=evil") {
		t.Fatal("GUID validation")
	}
}

func TestParseLDIFRootDSE(t *testing.T) {
	es, err := ParseLDIF("# record 1\ndn: \ndefaultNamingContext: DC=j2,DC=cnds,DC=test\n\n# returned 1 records\n")
	if err != nil || len(es) != 1 || es[0].DN != "" || es[0].First("defaultNamingContext") != "DC=j2,DC=cnds,DC=test" {
		t.Fatalf("rootDSE: %+v %v", es, err)
	}
}

type exit32 struct{}

func (exit32) Error() string { return "exit status 32" }
func (exit32) ExitCode() int { return 32 }

func TestNoSuchObject(t *testing.T) {
	if !noSuchObject(exit32{}, "") || noSuchObject(errors.New("exit status 1"), "") || !noSuchObject(errors.New("x"), "No such object") {
		t.Fatal("LDAP_NO_SUCH_OBJECT detection")
	}
}
