package directoryctl

import (
	"strings"
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func TestFingerprintHidesValue(t *testing.T) {
	r := &UserReconciler{&Env{HMACKey: []byte("k")}}
	fp := r.fingerprint([]byte("S3cr3t-value"))
	if strings.Contains(fp, "S3cr3t-value") || len(fp) != 64 {
		t.Fatalf("fingerprint leaks or wrong length: %q", fp)
	}
	if fp == r.fingerprint([]byte("other")) {
		t.Fatal("different values must give different fingerprints")
	}
	// A different key gives a different fingerprint: a status value is useless without the DC volume.
	if fp == (&UserReconciler{&Env{HMACKey: []byte("k2")}}).fingerprint([]byte("S3cr3t-value")) {
		t.Fatal("fingerprint must depend on the key")
	}
}

func TestSameFold(t *testing.T) {
	if !sameFold([]string{"HTTP/a", "LDAP/b"}, []string{"ldap/b", "http/a"}) {
		t.Fatal("order and case must not matter")
	}
	if sameFold([]string{"HTTP/a"}, []string{"HTTP/a", "HTTP/c"}) {
		t.Fatal("different sets")
	}
}

func TestDescriptiveAttrs(t *testing.T) {
	d, m := "Jane", "jane@x"
	u := &sambav1.SambaUser{Spec: sambav1.SambaUserSpec{DisplayName: &d, Mail: &m}}
	a := descriptiveAttrs(u)
	if a["displayName"] != "Jane" || a["mail"] != "jane@x" {
		t.Fatalf("attrs = %v", a)
	}
	if _, ok := a["description"]; ok {
		t.Fatal("an absent attribute must not be managed")
	}
}

func TestParseInt(t *testing.T) {
	if parseInt("512") != 512 || parseInt(" 66048 ") != 66048 || parseInt("") != 0 {
		t.Fatal("parseInt")
	}
}
