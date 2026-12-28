package sink

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/cloudnative-ds/cnds/internal/updates/ocistore"
	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// TestLiveOCISinkStream pushes an update through the gcr streaming OCI sink (content as a stream.Layer, sha256
// computed on the fly), then reads it back with the oras client (cross-library: gcr writes, oras serves). Gated:
//
//	OCI_LIVE=1 go test ./internal/updates/sink/ -run Live -v
func TestLiveOCISinkStream(t *testing.T) {
	if os.Getenv("OCI_LIVE") == "" {
		t.Skip("set OCI_LIVE=1 to run against a real registry")
	}
	user, pass := dockerCreds(t, "ghcr.io")
	repo := "ghcr.io/example-org/updates/sinktest"
	s, err := NewOCI(repo, user, pass, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	e := &store.Entry{
		GUID: "59653007-e2e9-4f71-8525-2ff588527978", KB: "5131090", Type: "Software",
		Title: "2026-11 Cumulative Update (KB5131090)", RevisionNumber: 200,
		Supersedes: []string{"3627a339-31ba-4686-8354-60207c0b1623"},
	}
	meta := []byte(`<upd:Update><upd:Title>2026-11 Cumulative Update (KB5131090)</upd:Title></upd:Update>`)
	cab := make([]byte, 200000)
	for i := range cab {
		cab[i] = byte(i % 251)
	}
	contents := []ContentSource{{
		Name: "test-KB5131090.cab", Size: int64(len(cab)), Digest: "sha1:deadbeef",
		Open: func(ctx context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(cab)), nil },
	}}

	if _, err := s.PutUpdate(ctx, e, meta, contents); err != nil {
		t.Fatalf("PutUpdate: %v", err)
	}
	if err := s.Finalize(ctx, &store.Index{Version: 1, Channel: "corp", Entries: []store.Entry{*e}}, nil); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	t.Logf("sink pushed update + catalog to %s", repo)

	// Read back with oras (the server's client).
	c, err := ocistore.New(ocistore.Config{Repository: repo, Username: user, Password: pass})
	if err != nil {
		t.Fatal(err)
	}
	manB, err := c.GetManifest(ctx, strings.ToLower(e.GUID))
	if err != nil {
		t.Fatalf("get manifest: %v", err)
	}
	m, err := ocistore.ParseManifest(manB)
	if err != nil {
		t.Fatal(err)
	}
	if m.Annotations[ocistore.AnnKB] != "5131090" {
		t.Fatalf("annotations lost: %v", m.Annotations)
	}
	if m.Config.MediaType != ocistore.MediaTypeConfig {
		t.Fatalf("config media type = %q, want %q", m.Config.MediaType, ocistore.MediaTypeConfig)
	}
	cl := m.ContentLayer()
	if cl == nil {
		t.Fatalf("no content layer: %+v", m.Layers)
	}
	t.Logf("manifest: artifactType=%s kb=%s configMT=%s contentDigest=%s", m.ArtifactType, m.Annotations[ocistore.AnnKB], m.Config.MediaType, cl.Digest)

	// Catalog readable + carries our content digest.
	catB, err := c.FetchConfigBlob(ctx, ocistore.CatalogTag)
	if err != nil {
		t.Fatalf("fetch catalog: %v", err)
	}
	cat, err := store.UnmarshalCatalog(catB)
	if err != nil {
		t.Fatal(err)
	}
	if cat.Content["test-KB5131090.cab"] != cl.Digest {
		t.Fatalf("catalog content digest mismatch: %q vs layer %q", cat.Content["test-KB5131090.cab"], cl.Digest)
	}
	if cat.Index.Channel != "corp" {
		t.Fatalf("lineage channel lost through the OCI catalog round-trip: %q", cat.Index.Channel)
	}
	t.Logf("catalog: %d entries, channel=%q, content[test.cab]=%s", len(cat.Index.Entries), cat.Index.Channel, cat.Content["test-KB5131090.cab"])

	// Range-GET the streamed content blob.
	body, status, crange, _, err := c.GetBlobRange(ctx, cl.Digest, "bytes=0-15")
	if err != nil {
		t.Fatalf("range: %v", err)
	}
	b, _ := io.ReadAll(body)
	_ = body.Close()
	if status != 206 || len(b) != 16 {
		t.Fatalf("range not honored: status=%d len=%d", status, len(b))
	}
	for i := range b {
		if b[i] != byte(i%251) {
			t.Fatalf("range bytes wrong at %d", i)
		}
	}
	t.Logf("RANGE on streamed content: status=%d crange=%q — OK (raw bytes, streamed push via oras)", status, crange)
}

// TestLiveOCISinkGC proves the destructive retention path against a REAL registry: push an update's payload and
// catalog it, then (via a fresh sink that reads the existing catalog's digests) Finalize with that payload in
// gcContent. The catalog must drop it and the blob must be gone from the registry. Gated by OCI_LIVE=1.
func TestLiveOCISinkGC(t *testing.T) {
	if os.Getenv("OCI_LIVE") == "" {
		t.Skip("set OCI_LIVE=1 to run against a real registry")
	}
	user, pass := dockerCreds(t, "ghcr.io")
	repo := "ghcr.io/example-org/updates/gctest"
	ctx := context.Background()

	const victim = "gc-victim.cab"
	cab := make([]byte, 120000)
	for i := range cab {
		cab[i] = byte((i * 7) % 251)
	}
	e := &store.Entry{
		GUID: "a1b2c3d4-0000-0000-0000-000000000001", KB: "9999991", Type: "Software", Title: "GC victim",
		Files: []store.FileRef{{Name: victim, Size: int64(len(cab)), InStore: true}},
	}
	contents := []ContentSource{{
		Name: victim, Size: int64(len(cab)), Digest: "sha1:cafe",
		Open: func(ctx context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(cab)), nil },
	}}

	// 1. Push + catalog (no GC): establishes victim.cab in the registry and the catalog.
	s1, err := NewOCI(repo, user, pass, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1.PutUpdate(ctx, e, []byte(`<u/>`), contents); err != nil {
		t.Fatalf("PutUpdate: %v", err)
	}
	if err := s1.Finalize(ctx, &store.Index{Version: 1, Entries: []store.Entry{*e}}, nil); err != nil {
		t.Fatalf("Finalize(no gc): %v", err)
	}

	// Read the digest the catalog recorded for the victim.
	c, err := ocistore.New(ocistore.Config{Repository: repo, Username: user, Password: pass})
	if err != nil {
		t.Fatal(err)
	}
	catB, err := c.FetchConfigBlob(ctx, ocistore.CatalogTag)
	if err != nil {
		t.Fatalf("fetch catalog: %v", err)
	}
	cat, _ := store.UnmarshalCatalog(catB)
	dig := cat.Content[victim]
	if dig == "" {
		t.Fatalf("victim not in catalog after push: %v", cat.Content)
	}
	if _, status, _, _, err := c.GetBlobRange(ctx, dig, "bytes=0-0"); err != nil || status != 206 {
		t.Fatalf("victim blob should exist before GC: status=%d err=%v", status, err)
	}
	// The update's artifact references the content layer before GC.
	if manB, err := c.GetManifest(ctx, strings.ToLower(e.GUID)); err == nil {
		if m, _ := ocistore.ParseManifest(manB); m == nil || m.ContentLayer() == nil {
			t.Fatalf("update artifact should have a content layer before GC")
		}
	}
	t.Logf("before GC: catalog[%s]=%s, blob present, artifact has content layer", victim, dig)

	// 2. Fresh sink reads the existing catalog (prevContent), then Finalize GCs the victim.
	s2, err := NewOCI(repo, user, pass, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Existing(ctx); err != nil {
		t.Fatalf("Existing: %v", err)
	}
	if err := s2.Finalize(ctx, &store.Index{Version: 1, Entries: []store.Entry{*e}}, []string{victim}); err != nil {
		t.Fatalf("Finalize(gc): %v", err)
	}

	// 3. Portable guarantees: the catalog dropped the payload (server stops serving it) and the update's artifact
	// no longer references the content blob (unreferenced → the registry's own GC reclaims it). Direct blob
	// reclaim is the registry's job and is not asserted here (registries do not portably allow blob DELETE).
	catB2, err := c.FetchConfigBlob(ctx, ocistore.CatalogTag)
	if err != nil {
		t.Fatalf("fetch catalog after gc: %v", err)
	}
	cat2, _ := store.UnmarshalCatalog(catB2)
	if _, ok := cat2.Content[victim]; ok {
		t.Fatalf("catalog still references the GC'd payload: %v", cat2.Content)
	}
	manB2, err := c.GetManifest(ctx, strings.ToLower(e.GUID))
	if err != nil {
		t.Fatalf("get manifest after gc: %v", err)
	}
	m2, _ := ocistore.ParseManifest(manB2)
	if m2 == nil || m2.ContentLayer() != nil {
		t.Fatalf("update artifact still references the content blob after GC (not unreferenced): %+v", m2)
	}
	t.Logf("after GC: catalog has no %s, artifact unreferenced the blob — destructive path proven", victim)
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
