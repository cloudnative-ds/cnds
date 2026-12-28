package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// remoteFLRunner answers the single anonymous rootDSE read remoteDomainFL makes against the seed address.
// reachErr simulates an unreachable seed; flOut is the domainFunctionality value ("" omits the attribute).
type remoteFLRunner struct {
	reachErr bool
	flOut    string
}

func (r *remoteFLRunner) Run(_ context.Context, _ string, name string, args ...string) (string, string, error) {
	joined := strings.Join(args, " ")
	if name == "ldbsearch" && strings.Contains(joined, "domainFunctionality") {
		// Must be an anonymous read (no Kerberos) of the seed address itself -- no DC FQDN/SPN needed.
		if !strings.Contains(joined, "ldap://10.20.1.5") || !strings.Contains(joined, "--use-kerberos=off") {
			return "", "unexpected invocation", errors.New("remoteDomainFL must read the seed anonymously")
		}
		if r.reachErr {
			return "", "cannot reach", errors.New("connection refused")
		}
		if r.flOut == "" {
			return "dn: \n", "", nil
		}
		return "dn: \ndomainFunctionality: " + r.flOut + "\n", "", nil
	}
	return "", "", nil
}

// TestRemoteDomainFL locks the takeover FL fix: before this DC joins an existing forest, it reads that
// forest's functional level from the seed DC so the join can advertise a matching level -- a Windows source
// rejects the NTDS Settings add (WERR_DS_INCOMPATIBLE_VERSION) when the joining DC claims a lower level.
func TestRemoteDomainFL(t *testing.T) {
	// Forest at 2016 (domainFunctionality 7) -> mapped enum string.
	if got := (&Agent{Runner: &remoteFLRunner{flOut: "7"}}).remoteDomainFL(context.Background(), "10.20.1.5"); got != "2016" {
		t.Fatalf("FL from a 2016 forest: got %q, want 2016", got)
	}
	// 2012_R2 forest (behavior-version 6).
	if got := (&Agent{Runner: &remoteFLRunner{flOut: "6"}}).remoteDomainFL(context.Background(), "10.20.1.5"); got != "2012_R2" {
		t.Fatalf("FL from a 2012_R2 forest: got %q, want 2012_R2", got)
	}
	// Empty seed -> no query, empty result (caller keeps samba-tool's default).
	if got := (&Agent{Runner: &remoteFLRunner{flOut: "7"}}).remoteDomainFL(context.Background(), ""); got != "" {
		t.Fatalf("empty seed must yield empty, got %q", got)
	}
	// Seed unreachable -> empty, so the join falls back to the default rather than wedging.
	if got := (&Agent{Runner: &remoteFLRunner{reachErr: true}}).remoteDomainFL(context.Background(), "10.20.1.5"); got != "" {
		t.Fatalf("unreachable seed must yield empty, got %q", got)
	}
	// DC answers but omits domainFunctionality -> empty (unknown value maps to empty).
	if got := (&Agent{Runner: &remoteFLRunner{flOut: ""}}).remoteDomainFL(context.Background(), "10.20.1.5"); got != "" {
		t.Fatalf("missing domainFunctionality must yield empty, got %q", got)
	}
}
