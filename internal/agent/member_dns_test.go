package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// flakyNetRunner fails the first `failFirst` `net` invocations, then succeeds. Other commands always succeed.
type flakyNetRunner struct {
	failFirst int
	n         int
}

func (f *flakyNetRunner) Run(_ context.Context, _ string, name string, _ ...string) (string, string, error) {
	if name == "net" {
		f.n++
		if f.n <= f.failFirst {
			return "", "DNS update failed!", errors.New("exit status 1")
		}
	}
	return "", "", nil
}

func TestRegisterAddressRetryClearsError(t *testing.T) {
	cfg, _ := json.Marshal(MemberConfig{RegisterFQDN: "fs.corp.example.org", RegisterIP: "192.168.0.216"})
	a := &Agent{Runner: &flakyNetRunner{failFirst: 1}, FS: memFS{MemberConfigFile: cfg}}

	// First attempt fails (DC not ready): the dns-register error is recorded.
	if err := a.registerAddress(context.Background()); err == nil {
		t.Fatal("expected an error on the first dns register attempt")
	}
	if de := a.Status().DirectoryError; !strings.HasPrefix(de, "dns register:") {
		t.Fatalf("DirectoryError = %q, want a dns register error", de)
	}

	// Second attempt succeeds (DC up): the stale dns-register error is cleared.
	if err := a.registerAddress(context.Background()); err != nil {
		t.Fatalf("expected the retry to succeed, got %v", err)
	}
	if de := a.Status().DirectoryError; de != "" {
		t.Errorf("DirectoryError should be cleared on success, got %q", de)
	}
}

func TestRegisterAddressDoesNotClobberOtherError(t *testing.T) {
	cfg, _ := json.Marshal(MemberConfig{RegisterFQDN: "fs.corp.example.org", RegisterIP: "192.168.0.216"})
	a := &Agent{Runner: &flakyNetRunner{failFirst: 0}, FS: memFS{MemberConfigFile: cfg}}
	a.update(func(s *Status) { s.DirectoryError = "acl: group not found" })

	// A successful dns register must not wipe an unrelated ACL error.
	if err := a.registerAddress(context.Background()); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if de := a.Status().DirectoryError; de != "acl: group not found" {
		t.Errorf("unrelated DirectoryError was clobbered: %q", de)
	}
}
