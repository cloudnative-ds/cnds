package directoryctl

import (
	"strings"
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func ppI32(v int32) *int32 { return new(v) }

func TestPasswordSettingsParseAndFlags(t *testing.T) {
	show := `Password informations for domain 'DC=corp'

Password complexity: on
Store plaintext passwords: off
Password history length: 24
Minimum password length: 7
Minimum password age (days): 1
Maximum password age (days): 42
Account lockout duration (mins): 30
Account lockout threshold (attempts): 0
Reset account lockout after (mins): 30`

	cur := parsePasswordSettings(show)
	if !cur.parsed || cur.minLength != 7 || !cur.complexity || cur.history != 24 ||
		cur.minAgeDays != 1 || cur.maxAgeDays != 42 || cur.lockoutThreshold != 0 ||
		cur.lockoutDur != 30 || cur.lockoutReset != 30 {
		t.Fatalf("parse wrong: %+v", cur)
	}

	// Identical desired -> nothing to set.
	if f := passwordSettingsFlags(&sambav1.PasswordPolicySpec{MinLength: ppI32(7), Complexity: new(true)}, cur); len(f) != 0 {
		t.Errorf("unchanged values should yield no flags, got %v", f)
	}

	// Only the differing, set fields are emitted.
	p := &sambav1.PasswordPolicySpec{MinLength: ppI32(12), Complexity: new(true), MaxAgeDays: ppI32(0), LockoutThreshold: ppI32(5)}
	joined := strings.Join(passwordSettingsFlags(p, cur), " ")
	for _, want := range []string{"--min-pwd-length=12", "--max-pwd-age=0", "--account-lockout-threshold=5"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in %q", want, joined)
		}
	}
	if strings.Contains(joined, "complexity") {
		t.Errorf("unchanged complexity must not be re-set: %q", joined)
	}
	if strings.Contains(joined, "history") {
		t.Errorf("unset history must not appear: %q", joined)
	}

	// Current not parseable -> apply every set field (converge rather than skip).
	if f := passwordSettingsFlags(&sambav1.PasswordPolicySpec{MinLength: ppI32(7), Complexity: new(false)}, passwordSettings{}); len(f) != 2 {
		t.Errorf("unparsed current should apply all set fields, got %v", f)
	}
}
