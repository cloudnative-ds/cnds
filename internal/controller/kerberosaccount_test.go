package controller

import (
	"strings"
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestKerberosAccount locks S-21: long-named enrollments must not collapse to the same sAMAccountName.
func TestKerberosAccount(t *testing.T) {
	ce := func(ns, name string) *sambav1.SambaCertEnrollment {
		return &sambav1.SambaCertEnrollment{Namespace: ns, Name: name}
	}
	short := kerberosAccount(ce("ad", "enroll"))
	if short != "ces-enroll" {
		t.Fatalf("short name = %q, want ces-enroll", short)
	}
	// Two long names sharing a 20-char prefix: must differ, stay <=20, and be pattern-valid.
	a := kerberosAccount(ce("ad", "machine-autoenrollment-primary"))
	b := kerberosAccount(ce("ad", "machine-autoenrollment-secondary"))
	for _, n := range []string{a, b} {
		if len(n) > 20 {
			t.Errorf("account %q exceeds 20 chars", n)
		}
		if strings.ContainsFunc(n, func(r rune) bool {
			allowed := r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			return !allowed
		}) {
			t.Errorf("account %q has an invalid character", n)
		}
	}
	if a == b {
		t.Fatalf("two long-named enrollments collapsed to the same account %q (S-21)", a)
	}
}
