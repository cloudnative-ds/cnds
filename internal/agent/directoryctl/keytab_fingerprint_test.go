package directoryctl

import "testing"

func TestKeytabFingerprint(t *testing.T) {
	a := keytabFingerprint("132500000000000000", []string{"svc@CORP", "HTTP/host@CORP"})
	if a == "" {
		t.Fatal("non-empty pwdLastSet should fingerprint")
	}
	// Principal order must not matter (the keytab content does not depend on it).
	b := keytabFingerprint("132500000000000000", []string{"HTTP/host@CORP", "svc@CORP"})
	if a != b {
		t.Errorf("fingerprint should be order-independent: %s != %s", a, b)
	}
	// A password change (pwdLastSet moves) must change the fingerprint -> re-export.
	if c := keytabFingerprint("132599999999999999", []string{"svc@CORP", "HTTP/host@CORP"}); c == a {
		t.Error("different pwdLastSet must change the fingerprint")
	}
	// An added SPN must change the fingerprint.
	if d := keytabFingerprint("132500000000000000", []string{"svc@CORP", "HTTP/host@CORP", "HOST/host@CORP"}); d == a {
		t.Error("a changed principal set must change the fingerprint")
	}
	// Without pwdLastSet we cannot tell whether keys changed: return "" so the caller never skips the export.
	if e := keytabFingerprint("", []string{"svc@CORP"}); e != "" {
		t.Errorf("empty pwdLastSet must yield empty fingerprint, got %q", e)
	}
}
