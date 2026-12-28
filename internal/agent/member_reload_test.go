package agent

import (
	"context"
	"testing"

	"github.com/cloudnative-ds/cnds/internal/samba"
)

// TestReloadConfigHashOnlyOnFullSuccess locks Q-05: a hot reload whose ACL pose fails must NOT memorize the
// config hash (so the next poll retries), and must return the error; a clean reload advances the hash.
func TestReloadConfigHashOnlyOnFullSuccess(t *testing.T) {
	fs := memFS{}
	a := &Agent{Runner: &fakeRunner{created: fs}, FS: fs}
	a.update(func(s *Status) { s.AppliedConfigHash = "OLD" })

	// A share whose group never resolves (fakeRunner returns empty for `wbinfo -n`) -> applyShareACL fails.
	bad := []Share{{Name: "projets", Path: samba.StateDir + "/shares/projets", ReadWriteGroups: []string{"ghosts"}}}
	if err := a.reloadConfig(context.Background(), []byte("[global]\n"), bad, nil, "NEW"); err == nil {
		t.Fatal("reloadConfig must return the ACL error")
	}
	if got := a.Status().AppliedConfigHash; got != "OLD" {
		t.Errorf("hash advanced despite ACL failure: got %q, want OLD", got)
	}
	if got := a.Status().Shares; len(got) != 0 {
		t.Errorf("a share whose ACL failed must not be reported served: %v", got)
	}

	// A share with no groups -> ACL succeeds -> hash advances and the share is served.
	good := []Share{{Name: "pub", Path: samba.StateDir + "/shares/pub"}}
	if err := a.reloadConfig(context.Background(), []byte("[global]\n"), good, nil, "NEW2"); err != nil {
		t.Fatalf("clean reload must succeed: %v", err)
	}
	if got := a.Status().AppliedConfigHash; got != "NEW2" {
		t.Errorf("hash not advanced on success: got %q, want NEW2", got)
	}
}
