package sink

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"strings"
	"time"

	"github.com/cloudnative-ds/cnds/internal/updates/ocistore"
	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// ociSink writes each update straight into an OCI registry (no S3, no transit, no scratch). The payload is
// TRUE-streamed from its origin into the registry via the OCI chunked upload (ocistore.PushBlobStreaming): the
// sha256 is computed on the fly and the exact RAW .cab lands in the registry (no gzip), so the server serves
// the bytes the Windows client expects. The config (Entry JSON) and metadata XML are small static blobs. One
// "_catalog" artifact is published at Finalize. All OCI I/O goes through oras-go (one stack).
type ociSink struct {
	cl          *ocistore.Client
	metaDigests map[string]string
	content     map[string]string
	prevMeta    map[string]string // carried forward from the existing catalog (unchanged updates)
	prevContent map[string]string
	// pendingMeta records the metadata-layer descriptor PutMetadata pushed for a GUID, so PutContent can build
	// the manifest. The config (Entry JSON) is pushed by PutContent, not here, because the entry's FileRefs are
	// only finalized (MUUrl/InStore) once content is resolved — so the config blob reflects the final entry.
	pendingMeta map[string]*ocistore.Descriptor
}

// NewOCI builds an OCI sink for repo (e.g. "icr.example.com/updates/corp") with Basic credentials. plainHTTP
// talks to the registry over HTTP (an in-cluster registry without TLS). The catalog is signed separately, after
// Finalize, by the mirror via cosign (see internal/updates/attest) — signing is an OCI-registry concern.
func NewOCI(repo, username, password string, plainHTTP bool, caCert []byte) (Sink, error) {
	cl, err := ocistore.New(ocistore.Config{Repository: repo, Username: username, Password: password, PlainHTTP: plainHTTP, CACert: caCert})
	if err != nil {
		return nil, err
	}
	return &ociSink{cl: cl, metaDigests: map[string]string{}, content: map[string]string{}, pendingMeta: map[string]*ocistore.Descriptor{}}, nil
}

func (o *ociSink) Name() string { return "oci" }

// Existing reads the published _catalog (if any) and remembers its blob-digest maps so Finalize can carry the
// unchanged updates' digests forward. Returns the catalog's index (entries + anchors), or nil if fresh.
func (o *ociSink) Existing(ctx context.Context) (*store.Index, error) {
	data, err := o.cl.FetchConfigBlob(ctx, ocistore.CatalogTag)
	if err != nil {
		return nil, nil // no catalog yet (fresh registry) — treat as a full sync
	}
	cat, err := store.UnmarshalCatalog(data)
	if err != nil {
		return nil, nil
	}
	if cat.MetaDigests != nil {
		o.prevMeta = cat.MetaDigests
	}
	if cat.Content != nil {
		o.prevContent = cat.Content
	}
	return cat.Index, nil
}

// PutMetadata pushes the update's (large) metadata-XML blob and records its layer descriptor; the manifest and
// the small config blob are published later by PutContent. Handing off + releasing the XML here is what keeps
// the streaming decode memory-constant.
func (o *ociSink) PutMetadata(ctx context.Context, e *store.Entry, metaXML []byte) error {
	tag := strings.ToLower(e.GUID)
	if len(metaXML) == 0 {
		o.pendingMeta[tag] = nil // mark seen, no metadata layer
		return nil
	}
	d, err := o.cl.PushBlob(ctx, metaXML)
	if err != nil {
		return err
	}
	o.metaDigests[tag] = d
	o.pendingMeta[tag] = &ocistore.Descriptor{MediaType: ocistore.MediaTypeMetadata, Digest: d, Size: int64(len(metaXML))}
	return nil
}

// PutContent streams the content blobs and publishes the update's artifact manifest (config = the FINAL Entry
// JSON + metadata layer from PutMetadata + content layers). Idempotent content (already present, carried from
// the existing catalog) is referenced, not re-streamed. Must be called once per update even with no content
// (publishes the manifest).
func (o *ociSink) PutContent(ctx context.Context, e *store.Entry, contents []ContentSource) (int64, error) {
	tag := strings.ToLower(e.GUID)
	cfg, _ := json.Marshal(e) // e is final here (FileRefs resolved), so the config blob matches the catalog
	cfgDig, err := o.cl.PushBlob(ctx, cfg)
	if err != nil {
		return 0, err
	}
	layers := []ocistore.Descriptor{}
	if md := o.pendingMeta[tag]; md != nil {
		layers = append(layers, *md)
	}
	var streamed int64
	for _, c := range contents {
		// Idempotent content: if the destination already holds this file (same name, from the existing catalog),
		// reference its digest and skip the download+upload entirely — a re-sync never re-streams a .cab it has.
		if d, ok := o.prevContent[c.Name]; ok {
			o.content[c.Name] = d
			layers = append(layers, ocistore.Descriptor{
				MediaType: ocistore.MediaTypeContent, Digest: d, Size: c.Size,
				Annotations: map[string]string{ocistore.AnnFilename: c.Name},
			})
			continue
		}
		// Content is streamed, so a mid-upload transient (a CDN/registry 5xx on a multi-GB .cab) cannot be
		// retried by rewinding the reader. But ContentSource.Open re-opens the origin from scratch, so we
		// retry the whole fetch+push a few times with backoff: a single transient no longer kills the run
		// (and, with no checkpoint, a killed run re-walks the entire catalog). Idempotent: the registry is
		// content-addressed, so a re-push of the same bytes is a no-op server-side.
		var dig string
		var perr error
		for attempt := range 5 {
			rc, oerr := c.Open(ctx)
			if oerr != nil {
				perr = oerr
			} else {
				dig, perr = o.cl.PushBlobStreaming(ctx, c.Size, rc)
				_ = rc.Close()
				if perr == nil {
					break
				}
			}
			if ctx.Err() != nil {
				return streamed, perr
			}
			log.Printf("ocisink: content %q attempt %d/5 failed: %v — re-opening source", c.Name, attempt+1, perr)
			time.Sleep(time.Duration(attempt+1) * 2 * time.Second)
		}
		if perr != nil {
			return streamed, fmt.Errorf("content %q after 5 attempts: %w", c.Name, perr)
		}
		o.content[c.Name] = dig
		streamed += c.Size
		layers = append(layers, ocistore.Descriptor{
			MediaType: ocistore.MediaTypeContent, Digest: dig, Size: c.Size,
			Annotations: map[string]string{ocistore.AnnFilename: c.Name},
		})
	}
	man, _ := ocistore.NewManifest(
		ocistore.Descriptor{MediaType: ocistore.MediaTypeConfig, Digest: cfgDig, Size: int64(len(cfg))},
		layers, ocistore.AnnotationsForEntry(e))
	delete(o.pendingMeta, tag)
	return streamed, o.cl.PushManifest(ctx, tag, man, ocistore.MediaTypeManifest)
}

func (o *ociSink) PutUpdate(ctx context.Context, e *store.Entry, metaXML []byte, contents []ContentSource) (int64, error) {
	if err := o.PutMetadata(ctx, e, metaXML); err != nil {
		return 0, err
	}
	return o.PutContent(ctx, e, contents)
}

func (o *ociSink) Finalize(ctx context.Context, ix *store.Index, gcContent []string) error {
	// Merge this run's new digests over the ones carried from the existing catalog (unchanged updates), so the
	// published catalog covers the whole merged index, not just the delta.
	meta := mergeDigests(o.prevMeta, o.metaDigests)
	content := mergeDigests(o.prevContent, o.content)
	// Retention GC. Registries do NOT portably allow a direct blob DELETE (many answer 405), so reclaim is by
	// UNREFERENCING: drop the GC'd payloads from the catalog (functional GC — the server stops serving them), and
	// re-push each owning update's artifact WITHOUT its GC'd content layer. The blob then has no manifest
	// reference and the registry's own GC reclaims it. The catalog below is written WITHOUT the GC'd content.
	if len(gcContent) > 0 {
		gc := make(map[string]bool, len(gcContent))
		for _, n := range gcContent {
			gc[n] = true
			delete(content, n)
		}
		seen := map[string]bool{}
		for i := range ix.Entries {
			e := &ix.Entries[i]
			if seen[e.GUID] {
				continue
			}
			for _, f := range e.Files {
				if gc[f.Name] {
					seen[e.GUID] = true
					if err := o.repushWithoutContent(ctx, e.GUID, gc); err != nil {
						return err
					}
					break
				}
			}
		}
	}
	cat := &store.Catalog{Index: ix, MetaDigests: meta, Content: content}
	data, err := cat.Marshal()
	if err != nil {
		return err
	}
	dig, err := o.cl.PushBlob(ctx, data)
	if err != nil {
		return err
	}
	man, _ := ocistore.NewManifest(
		ocistore.Descriptor{MediaType: ocistore.MediaTypeCatalog, Digest: dig, Size: int64(len(data))}, nil, nil)
	return o.cl.PushManifest(ctx, ocistore.CatalogTag, man, ocistore.MediaTypeManifest)
}

// repushWithoutContent re-pushes an update's artifact manifest with its GC'd content layers removed (keeping the
// config, the metadata layer, and any non-GC'd content), so the removed payload blobs lose their manifest
// reference and the registry can reclaim them. A missing artifact or an unchanged manifest is a no-op.
func (o *ociSink) repushWithoutContent(ctx context.Context, guid string, gc map[string]bool) error {
	tag := strings.ToLower(guid)
	manB, err := o.cl.GetManifest(ctx, tag)
	if err != nil {
		return nil // artifact already gone — nothing to unreference
	}
	m, err := ocistore.ParseManifest(manB)
	if err != nil {
		return err
	}
	kept := make([]ocistore.Descriptor, 0, len(m.Layers))
	changed := false
	for _, l := range m.Layers {
		if l.MediaType == ocistore.MediaTypeContent && gc[l.Annotations[ocistore.AnnFilename]] {
			changed = true
			continue
		}
		kept = append(kept, l)
	}
	if !changed {
		return nil
	}
	man, _ := ocistore.NewManifest(m.Config, kept, m.Annotations)
	return o.cl.PushManifest(ctx, tag, man, ocistore.MediaTypeManifest)
}

func (o *ociSink) Close() error { return nil }

// mergeDigests overlays new onto base (new wins), tolerating nil inputs.
func mergeDigests(base, new map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(new))
	maps.Copy(out, base)
	maps.Copy(out, new)
	return out
}
