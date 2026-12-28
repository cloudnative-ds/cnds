package sysvolsync

import (
	"strings"
	"testing"
)

// TestSafeJoinStaysUnderRoot guards S-13: whatever a peer manifest sends, the resolved path never leaves the
// synced root. safeJoin clamps a climbing path back under root (path.Clean on an absolute form) rather than
// returning a path outside it.
func TestSafeJoinStaysUnderRoot(t *testing.T) {
	root := "/var/lib/samba/state/sysvol"
	for _, p := range []string{
		"corp.example.org/Policies/{1234}/GPT.INI",
		"a/b/c",
		"file",
		"./x",
		"a/../b",
		// Hostile inputs from an untrusted peer: must resolve under root, never escape it.
		"../etc/passwd",
		"../../x",
		"a/../../b",
		"foo/../../../etc/cron.d/x",
		"..",
		"/etc/shadow",
	} {
		dst, ok := safeJoin(root, p)
		if !ok {
			continue // rejected outright is also safe
		}
		if dst != root && !strings.HasPrefix(dst, root+"/") {
			t.Errorf("safeJoin(%q)=%q escapes root %q", p, dst, root)
		}
	}
}
