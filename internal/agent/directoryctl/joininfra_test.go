package directoryctl

import (
	"context"
	"strings"
	"testing"

	"github.com/cloudnative-ds/cnds/internal/directory"
)

// dispatchRunner answers by tool name: ldbsearch returns canned LDIF, ldbmodify records the LDIF it received.
type dispatchRunner struct {
	searchOut   string
	modifyLDIF  string
	modifyCalls int
}

func (d *dispatchRunner) Run(_ context.Context, stdin, name string, _ ...string) (string, string, error) {
	switch name {
	case "ldbsearch":
		return d.searchOut, "", nil
	case "ldbmodify":
		d.modifyCalls++
		d.modifyLDIF = stdin
		return "Modified 1 records successfully", "", nil
	}
	return "", "", nil
}

const tBaseDN = "DC=corp,DC=cnds,DC=test"

func wkoLDIF(computersTarget string) string {
	return "dn: " + tBaseDN + "\n" +
		"wellKnownObjects: B:32:18E2EA80684F11D2B9AA00C04F79F805:CN=Deleted Objects," + tBaseDN + "\n" +
		"wellKnownObjects: " + computersWKOPrefix + computersTarget + "\n"
}

func newJoinInfra(fr directory.Runner) *JoinInfraReconciler {
	return &JoinInfraReconciler{Env: &Env{BaseDN: tBaseDN, LDB: &directory.LDB{Runner: fr, URL: "sam.ldb"}}}
}

// The computer-container redirect (gpo-ou-findings #2) repoints only the Computers well-known object, writes
// only on drift, and leaves the other well-known objects untouched (no bare "replace").
func TestApplyComputerRedirect(t *testing.T) {
	ouDN := "OU=Workstations,OU=cnds," + tBaseDN

	t.Run("redirects on drift", func(t *testing.T) {
		fr := &dispatchRunner{searchOut: wkoLDIF("CN=Computers," + tBaseDN)}
		if err := newJoinInfra(fr).applyComputerRedirect(context.Background(), ouDN); err != nil {
			t.Fatal(err)
		}
		if fr.modifyCalls != 1 {
			t.Fatalf("expected exactly one ldbmodify, got %d", fr.modifyCalls)
		}
		for _, want := range []string{
			"delete: wellKnownObjects\nwellKnownObjects: " + computersWKOPrefix + "CN=Computers," + tBaseDN,
			"add: wellKnownObjects\nwellKnownObjects: " + computersWKOPrefix + ouDN,
		} {
			if !strings.Contains(fr.modifyLDIF, want) {
				t.Errorf("LDIF missing %q\n---\n%s", want, fr.modifyLDIF)
			}
		}
		if strings.Contains(fr.modifyLDIF, "18E2EA80") {
			t.Errorf("redirect must touch only the Computers WKO, not the others:\n%s", fr.modifyLDIF)
		}
	})

	t.Run("no write when already pointing at the target", func(t *testing.T) {
		fr := &dispatchRunner{searchOut: wkoLDIF(ouDN)}
		if err := newJoinInfra(fr).applyComputerRedirect(context.Background(), ouDN); err != nil {
			t.Fatal(err)
		}
		if fr.modifyCalls != 0 {
			t.Fatalf("expected no write when already correct, got %d", fr.modifyCalls)
		}
	})

	t.Run("case-insensitive DN comparison is a no-op", func(t *testing.T) {
		fr := &dispatchRunner{searchOut: wkoLDIF(strings.ToLower(ouDN))}
		if err := newJoinInfra(fr).applyComputerRedirect(context.Background(), ouDN); err != nil {
			t.Fatal(err)
		}
		if fr.modifyCalls != 0 {
			t.Fatalf("DN comparison should be case-insensitive (no write), got %d writes", fr.modifyCalls)
		}
	})

	t.Run("errors when the Computers WKO is absent", func(t *testing.T) {
		fr := &dispatchRunner{searchOut: "dn: " + tBaseDN + "\n"}
		if err := newJoinInfra(fr).applyComputerRedirect(context.Background(), ouDN); err == nil {
			t.Fatal("expected an error when no Computers well-known object is present")
		}
	})
}
