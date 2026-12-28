package agent

import (
	"context"
	"strings"
	"testing"
)

// TestBindTrustDNS_EnsureWritesZoneAndReloads locks #2: wiring a trust's forward zone renders a forward-only
// zone into the trusts include and hot-reloads named exactly once; an identical re-wire is a no-op (no reload).
func TestBindTrustDNS_EnsureWritesZoneAndReloads(t *testing.T) {
	fs := memFS{}
	reloads := 0
	td := newBindTrustDNS(fs, func() error { reloads++; return nil }, Bootstrap{})

	if err := td.EnsureForwardZone(context.Background(), "REMOTE.EXAMPLE.ORG", []string{"10.0.0.1", "10.0.0.2"}); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	got := string(fs[namedTrustsConf])
	for _, want := range []string{`zone "remote.example.org" {`, "type forward;", "forward only;", "forwarders { 10.0.0.1; 10.0.0.2; };"} {
		if !strings.Contains(got, want) {
			t.Fatalf("trusts include missing %q:\n%s", want, got)
		}
	}
	if reloads != 1 {
		t.Fatalf("expected 1 reload, got %d", reloads)
	}
	// Idempotent: same realm + servers → no rewrite/reload.
	if err := td.EnsureForwardZone(context.Background(), "remote.example.org", []string{"10.0.0.1", "10.0.0.2"}); err != nil {
		t.Fatalf("Ensure idempotent: %v", err)
	}
	if reloads != 1 {
		t.Fatalf("idempotent Ensure must not reload again, got %d reloads", reloads)
	}
	// Changing the servers re-renders and reloads.
	if err := td.EnsureForwardZone(context.Background(), "remote.example.org", []string{"10.0.0.9"}); err != nil {
		t.Fatalf("Ensure change: %v", err)
	}
	if reloads != 2 || !strings.Contains(string(fs[namedTrustsConf]), "forwarders { 10.0.0.9; };") {
		t.Fatalf("server change must re-render+reload, reloads=%d\n%s", reloads, fs[namedTrustsConf])
	}
}

// TestBindTrustDNS_SkipsBootstrapZone locks that a realm already forwarded by a hand-written
// conditionalForwarder is NOT wired again (a duplicate `zone {}` makes named refuse to load).
func TestBindTrustDNS_SkipsBootstrapZone(t *testing.T) {
	fs := memFS{}
	reloads := 0
	b := Bootstrap{ConditionalForwarders: []ConditionalForwarder{{Zone: "remote.example.org", Servers: []string{"10.0.0.1"}}}}
	td := newBindTrustDNS(fs, func() error { reloads++; return nil }, b)

	if err := td.EnsureForwardZone(context.Background(), "REMOTE.EXAMPLE.ORG", []string{"10.0.0.1"}); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if _, wrote := fs[namedTrustsConf]; wrote {
		t.Fatalf("a bootstrap-covered realm must not be written to the trusts include")
	}
	if reloads != 0 {
		t.Fatalf("a bootstrap-covered realm must not reload named, got %d", reloads)
	}
}

// TestBindTrustDNS_RejectsInvalid locks the injection guards: a realm carrying a named metacharacter and an
// empty/invalid server set are refused (no write, no reload).
func TestBindTrustDNS_RejectsInvalid(t *testing.T) {
	fs := memFS{}
	reloads := 0
	td := newBindTrustDNS(fs, func() error { reloads++; return nil }, Bootstrap{})

	if err := td.EnsureForwardZone(context.Background(), "evil\"; };\nzone\"x", []string{"10.0.0.1"}); err == nil {
		t.Fatal("a realm with named metacharacters must be rejected")
	}
	if err := td.EnsureForwardZone(context.Background(), "remote.example.org", []string{"not-an-ip"}); err == nil {
		t.Fatal("a server set with no valid IP must be rejected")
	}
	if _, wrote := fs[namedTrustsConf]; wrote || reloads != 0 {
		t.Fatalf("rejected input must not write or reload (wrote=%v reloads=%d)", fs[namedTrustsConf] != nil, reloads)
	}
}

// TestBindTrustDNS_RemoveDropsZone locks that removing a trust drops its zone and reloads; a second remove is
// a no-op, and multiple zones render in a deterministic order.
func TestBindTrustDNS_RemoveDropsZone(t *testing.T) {
	fs := memFS{}
	reloads := 0
	td := newBindTrustDNS(fs, func() error { reloads++; return nil }, Bootstrap{})
	_ = td.EnsureForwardZone(context.Background(), "b.example.org", []string{"10.0.0.2"})
	_ = td.EnsureForwardZone(context.Background(), "a.example.org", []string{"10.0.0.1"})

	// Deterministic order: a before b.
	got := string(fs[namedTrustsConf])
	if ia, ib := strings.Index(got, `"a.example.org"`), strings.Index(got, `"b.example.org"`); ia < 0 || ib < 0 || ia > ib {
		t.Fatalf("zones must render sorted (a before b):\n%s", got)
	}
	before := reloads
	if err := td.RemoveForwardZone(context.Background(), "A.EXAMPLE.ORG"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if reloads != before+1 || strings.Contains(string(fs[namedTrustsConf]), `"a.example.org"`) {
		t.Fatalf("Remove must drop the zone and reload once")
	}
	// Second remove of the same realm: no-op.
	before = reloads
	if err := td.RemoveForwardZone(context.Background(), "a.example.org"); err != nil {
		t.Fatalf("Remove absent: %v", err)
	}
	if reloads != before {
		t.Fatalf("removing an absent zone must not reload")
	}
}

// TestRenderNamedConfIncludesTrusts locks that named.conf pulls in the runtime trusts include so the trust
// reconciler's zones take effect.
func TestRenderNamedConfIncludesTrusts(t *testing.T) {
	if !strings.Contains(renderNamedConf(Bootstrap{Realm: "corp.example.org"}), `include "`+namedTrustsConf+`";`) {
		t.Fatal("named.conf must include the runtime trusts config")
	}
}
