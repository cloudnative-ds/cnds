package controller

import (
	"strings"
	"testing"
)

func TestGeneratePasswordMeetsADComplexity(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		pw, err := generatePassword(24)
		if err != nil || len(pw) != 24 {
			t.Fatalf("len=%d err=%v", len(pw), err)
		}
		for _, class := range []string{"ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "-_.+=@%"} {
			if !strings.ContainsAny(pw, class) {
				t.Fatalf("%q lacks a character of %q", pw, class)
			}
		}
		if seen[pw] {
			t.Fatal("duplicate password")
		}
		seen[pw] = true
	}
}
