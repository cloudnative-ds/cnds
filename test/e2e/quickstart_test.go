//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestQuickstart runs the exact commands of the README quickstart (the same manifest files) and checks
// that the domain becomes ready and Administrator authenticates. It is the "README verified by a test"
// criterion (spec §6 J5).
func TestQuickstart(t *testing.T) {
	s := NewSuite(t, "qs")
	const realm = "AD.EXAMPLE.ORG"

	kubectl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("kubectl", append([]string{"-n", s.NS}, args...)...)
		cmd.Env = append(os.Environ(), "KUBECONFIG="+os.Getenv("KUBECONFIG"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}

	// The README commands, verbatim (paths relative to the repo root).
	kubectl("apply", "-f", "../../examples/quickstart/00-issuer.yaml")
	kubectl("apply", "-f", "../../examples/quickstart/10-domain.yaml")
	kubectl("wait", "sambadomain/corp", "--for=condition=Ready", "--timeout=5m")

	d := s.Get("corp")
	if d.Status.DomainSID == "" || d.Status.DomainControllers[0].Address == "" {
		t.Fatalf("domain not fully ready: %+v", d.Status)
	}
	s.StartToolbox(d.Status.DomainControllers[0].Address, realm)
	s.Eventually("Administrator authenticates", 2*time.Minute, func() error {
		return s.Kinit("Administrator@"+realm, s.AdminPassword(d))
	})
}
