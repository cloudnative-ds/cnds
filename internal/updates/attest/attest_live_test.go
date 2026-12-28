package attest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/cosign/v3/pkg/cosign"

	"github.com/cloudnative-ds/cnds/internal/updates/ocistore"
)

// TestLiveSignAndDetect proves the mirror-status signing path against a REAL registry: generate an ephemeral
// cosign key, sign the published _catalog as an OCI 1.1 referrer, then confirm ocistore.SignatureReferrer (what
// the UpdateMirror controller uses for status.signedDigest) detects it. Needs an existing gctest:_catalog (push
// one via the sink live test first). Gated:
//
//	OCI_LIVE=1 go test ./internal/updates/attest/ -run Live -v
func TestLiveSignAndDetect(t *testing.T) {
	if os.Getenv("OCI_LIVE") == "" {
		t.Skip("set OCI_LIVE=1 to run against a real registry")
	}
	const registry = "ghcr.io"
	repo := registry + "/updates/gctest"
	ctx := context.Background()
	user, pass := dockerCreds(t, registry)

	// Ephemeral key, no passphrase.
	keys, err := cosign.GenerateKeyPair(func(bool) ([]byte, error) { return []byte(""), nil })
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	keyFile := filepath.Join(t.TempDir(), "cosign.key")
	if err := os.WriteFile(keyFile, keys.PrivateBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	reg := Registry{Username: user, Password: pass}
	if err := Sign(ctx, repo+":"+ocistore.CatalogTag, keyFile, []byte(""), reg); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	cl, err := ocistore.New(ocistore.Config{Repository: repo, Username: user, Password: pass})
	if err != nil {
		t.Fatal(err)
	}
	digest, signed, err := cl.SignatureReferrer(ctx, ocistore.CatalogTag)
	if err != nil {
		t.Fatalf("SignatureReferrer: %v", err)
	}
	if !signed {
		t.Fatalf("signature not detected on %s:_catalog (digest %s)", repo, digest)
	}
	if !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("bad catalog digest %q", digest)
	}
	t.Logf("signed catalog detected: digest=%s — status.signedDigest path proven", digest)
}

func dockerCreds(t *testing.T, registry string) (string, string) {
	t.Helper()
	b, err := os.ReadFile(os.Getenv("HOME") + "/.docker/config.json")
	if err != nil {
		t.Fatalf("docker config: %v", err)
	}
	var cfg struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(cfg.Auths[registry].Auth)
	if err != nil || len(raw) == 0 {
		t.Fatalf("no creds for %s", registry)
	}
	u, p, _ := strings.Cut(string(raw), ":")
	return u, p
}
