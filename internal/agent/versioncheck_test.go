package agent

import "testing"

func TestVersionUpgradeAllowed(t *testing.T) {
	cases := []struct {
		name            string
		current, target string
		want            bool
	}{
		{"same version", "4.21.3", "4.21.3", true},
		{"patch bump", "4.21.3", "4.21.7", true},
		{"one release up", "4.20.5", "4.21.0", true},
		{"vendor suffix, one release up", "4.20.1-SerNet-Debian-12", "4.21.3-SerNet-Debian-14", true},
		{"skip two releases", "4.20.1", "4.22.0", false},
		{"skip many releases", "4.19.0", "4.22.3", false},
		{"downgrade release", "4.21.3", "4.20.9", false},
		{"downgrade patch stays allowed-direction but lower release", "4.21.5", "4.21.2", true}, // same release, patch is advisory
		{"major jump", "4.21.3", "5.0.0", false},
		{"major downgrade", "4.21.3", "3.6.0", false},
		{"unparseable current -> never block", "garbage", "4.21.3", true},
		{"unparseable target -> never block", "4.21.3", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, reason := versionUpgradeAllowed(c.current, c.target)
			if got != c.want {
				t.Fatalf("versionUpgradeAllowed(%q,%q) = %v (%q), want %v", c.current, c.target, got, reason, c.want)
			}
			if !got && reason == "" {
				t.Errorf("a refusal must carry a reason")
			}
		})
	}
}

func TestParseSambaVersion(t *testing.T) {
	maj, rel, patch, ok := parseSambaVersion("Version 4.21.3-SerNet-Debian-14.1")
	if !ok || maj != 4 || rel != 21 || patch != 3 {
		t.Fatalf("parse = (%d,%d,%d,%v), want (4,21,3,true)", maj, rel, patch, ok)
	}
	if _, _, _, ok := parseSambaVersion("nope"); ok {
		t.Error("garbage should not parse")
	}
}
