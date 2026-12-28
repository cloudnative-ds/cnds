package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/cloudnative-ds/cnds/internal/samba"
)

// flRunner answers the two offline ldbsearch calls readDomainFL makes: the domain DN, then the domain NC's
// msDS-Behavior-Version. behavior="" simulates an unreadable level (empty/fresh volume).
type flRunner struct{ behavior string }

func (r *flRunner) Run(_ context.Context, _ string, name string, args ...string) (string, string, error) {
	joined := strings.Join(args, " ")
	switch {
	case name == "ldbsearch" && strings.Contains(joined, "defaultNamingContext"):
		return "dn: \ndefaultNamingContext: DC=tko,DC=cnds,DC=test\n", "", nil
	case name == "ldbsearch" && strings.Contains(joined, "msDS-Behavior-Version"):
		if r.behavior == "" {
			return "dn: DC=tko,DC=cnds,DC=test\n", "", nil
		}
		return "dn: DC=tko,DC=cnds,DC=test\nmsDS-Behavior-Version: " + r.behavior + "\n", "", nil
	}
	return "", "", nil
}

// TestPinFunctionalLevel locks the joinExisting FL fix: a DC whose operator config omits `ad dc functional
// level` (spec.functionalLevel unset on a takeover) must inherit the adopted forest's real level from
// sam.ldb, or samba refuses to prime a forest above 2008_R2.
func TestPinFunctionalLevel(t *testing.T) {
	const global = "[global]\n\trealm = TKO.CNDS.TEST\n[sysvol]\n\tpath = /x\n"

	// Forest at 2016 (behavior-version 7), config has no level → inject it right after [global].
	got := string((&Agent{Runner: &flRunner{behavior: "7"}}).pinFunctionalLevel(context.Background(), []byte(global)))
	if !strings.Contains(got, "ad dc functional level = 2016") {
		t.Fatalf("level not pinned: %q", got)
	}
	if i := strings.Index(got, "ad dc functional level"); i < strings.Index(got, "[global]") || i > strings.Index(got, "[sysvol]") {
		t.Fatalf("level not inside [global]: %q", got)
	}

	// Config already sets the level (spec.functionalLevel given) → untouched, even with a readable DB.
	const pinned = "[global]\n\tad dc functional level = 2012\n"
	if got := string((&Agent{Runner: &flRunner{behavior: "7"}}).pinFunctionalLevel(context.Background(), []byte(pinned))); got != pinned {
		t.Fatalf("config with an explicit level must be untouched: %q", got)
	}

	// Level unreadable (fresh/empty volume) → no-op, no bogus line.
	if got := string((&Agent{Runner: &flRunner{behavior: ""}}).pinFunctionalLevel(context.Background(), []byte(global))); got != global {
		t.Fatalf("unreadable level must be a no-op: %q", got)
	}
}

// TestInstallConfigValidatesBeforeInstall locks Q-02: a config rejected by testparm must NOT become the
// live smb.conf, and the candidate .new must be cleaned up.
func TestInstallConfigValidatesBeforeInstall(t *testing.T) {
	dst := samba.StateDir + "/etc/smb.conf"
	const live = "[global]\n  good = live\n"
	fs := memFS{
		samba.ConfigFile: []byte("[global]\n  bad = candidate\n"),
		dst:              []byte(live),
	}
	a := &Agent{Runner: &fakeRunner{created: fs, failOn: "testparm"}, FS: fs}

	if err := a.installConfig(context.Background()); err == nil {
		t.Fatal("installConfig must fail when testparm rejects the candidate")
	}
	if got := string(fs[dst]); got != live {
		t.Errorf("live smb.conf was replaced by the rejected config: %q", got)
	}
	if _, ok := fs[dst+".new"]; ok {
		t.Error("rejected candidate .new was not cleaned up")
	}
}
