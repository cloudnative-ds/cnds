package ocistore

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
)

// TestLivePushPullRange exercises the whole OCI store against a real registry (gated: set OCI_LIVE=1). It
// pushes a sample update artifact (config + metadata + content layers, with our annotations), reads the
// manifest back (annotations intact), and Range-GETs the content layer (206 + exact slice).
//
//	OCI_LIVE=1 go test ./internal/updates/ocistore/ -run Live -v
func TestLivePushPullRange(t *testing.T) {
	if os.Getenv("OCI_LIVE") == "" {
		t.Skip("set OCI_LIVE=1 to run against a real registry")
	}
	registry := os.Getenv("OCI_LIVE_REGISTRY")
	if registry == "" {
		registry = "ghcr.io"
	}
	repo := os.Getenv("OCI_LIVE_REPO")
	if repo == "" {
		repo = registry + "/example-org/updates/citest"
	}
	user, pass := dockerCreds(t, registry)
	c, err := New(Config{Repository: repo, Username: user, Password: pass})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// sample blobs
	cfgBlob := []byte(`{"guid":"59653007-e2e9-4f71-8525-2ff588527978","kb":"5131090","type":"Software"}`)
	xmlBlob := []byte(`<upd:Update><upd:Title>2026-11 Cumulative Update (KB5131090)</upd:Title></upd:Update>`)
	cabBlob := make([]byte, 4096)
	for i := range cabBlob {
		cabBlob[i] = byte(i % 251)
	}

	cfgDig, err := c.PushBlob(ctx, cfgBlob)
	if err != nil {
		t.Fatalf("push config: %v", err)
	}
	xmlDig, err := c.PushBlob(ctx, xmlBlob)
	if err != nil {
		t.Fatalf("push meta: %v", err)
	}
	cabDig, err := c.PushBlob(ctx, cabBlob)
	if err != nil {
		t.Fatalf("push content: %v", err)
	}

	ann := map[string]string{
		AnnKB: "5131090", AnnTitle: "2026-11 Cumulative Update (KB5131090)",
		AnnRevision: "200", AnnType: "Software",
		AnnSupersedes: "3627a339-31ba-4686-8354-60207c0b1623",
		AnnProducts:   "Microsoft Server operating system-21H2", AnnClassifications: "Security Updates",
	}
	manBytes, _ := NewManifest(
		Descriptor{MediaType: MediaTypeConfig, Digest: cfgDig, Size: int64(len(cfgBlob))},
		[]Descriptor{
			{MediaType: MediaTypeMetadata, Digest: xmlDig, Size: int64(len(xmlBlob))},
			{MediaType: MediaTypeContent, Digest: cabDig, Size: int64(len(cabBlob))},
		}, ann)

	tag := "59653007-e2e9-4f71-8525-2ff588527978"
	if err := c.PushManifest(ctx, tag, manBytes, MediaTypeManifest); err != nil {
		t.Fatalf("push manifest: %v", err)
	}
	t.Logf("pushed artifact %s:%s (%d-byte manifest)", c.Repository(), tag, len(manBytes))

	// BlobExists: the pushed content blob is present; a random digest is not.
	if ok, err := c.BlobExists(ctx, cabDig); err != nil || !ok {
		t.Fatalf("BlobExists(pushed)=%v err=%v, want true", ok, err)
	}
	if ok, _ := c.BlobExists(ctx, "sha256:"+strings.Repeat("0", 64)); ok {
		t.Fatalf("BlobExists(absent)=true, want false")
	}
	t.Logf("BlobExists: pushed=true absent=false — OK")

	// pull it back
	got, err := c.GetManifest(ctx, tag)
	if err != nil {
		t.Fatalf("get manifest: %v", err)
	}
	m, err := ParseManifest(got)
	if err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	if m.Annotations[AnnKB] != "5131090" || m.Annotations[AnnSupersedes] == "" {
		t.Fatalf("annotations lost: %v", m.Annotations)
	}
	t.Logf("manifest read back: artifactType=%s kb=%s supersedes=%s", m.ArtifactType, m.Annotations[AnnKB], m.Annotations[AnnSupersedes])
	cl := m.ContentLayer()
	if cl == nil || cl.Digest != cabDig {
		t.Fatalf("content layer missing/mismatch: %+v", cl)
	}

	// tags list includes ours
	tags, err := c.ListTags(ctx)
	if err != nil {
		t.Fatalf("list tags: %v", err)
	}
	t.Logf("tags: %v", tags)

	// Range-GET the content layer (the serving path): first 16 bytes -> 206
	body, status, crange, _, err := c.GetBlobRange(ctx, cabDig, "bytes=0-15")
	if err != nil {
		t.Fatalf("range get: %v", err)
	}
	b, _ := io.ReadAll(body)
	_ = body.Close()
	if status != 206 || len(b) != 16 {
		t.Fatalf("range not honored: status=%d got=%d bytes crange=%q", status, len(b), crange)
	}
	for i := range b {
		if b[i] != byte(i%251) {
			t.Fatalf("range bytes wrong at %d", i)
		}
	}
	t.Logf("RANGE on content blob: status=%d Content-Range=%q bytes=%d — OK", status, crange, len(b))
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
