package updates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strconv"
	"strings"
	"sync"

	"github.com/cloudnative-ds/cnds/internal/updates/ocistore"
	"github.com/cloudnative-ds/cnds/internal/updates/store"
	"oras.land/oras-go/v2/errdef"
)

// supportedCatalogVersion is the newest _catalog format version this build understands. A catalog stamped
// higher (a mirror newer than this server — version drift) is REFUSED rather than silently mis-read, so the
// mismatch surfaces as a degraded status instead of a partial, healthy-looking offer.
const supportedCatalogVersion = 1

// fetchCatalog loads the "_catalog" artifact, distinguishing three cases by its return:
//
//	(cat, nil)  catalog present and understood
//	(nil, nil)  no _catalog artifact (fresh / catalogless store) — the caller MAY walk manifests
//	(nil, err)  _catalog present but UNREADABLE / unparseable / a newer format than this build supports —
//	            the caller must NOT walk (a partial walk looks healthy while hiding a broken catalog); it must
//	            surface err so the server reports Degraded.
func fetchCatalog(ctx context.Context, oci *ocistore.Client) (*store.Catalog, error) {
	data, err := oci.FetchConfigBlob(ctx, ocistore.CatalogTag)
	if err != nil {
		if errors.Is(err, errdef.ErrNotFound) || strings.Contains(err.Error(), "name unknown") || strings.Contains(err.Error(), "not known to registry") {
			return nil, nil // no _catalog artifact — fresh registry
		}
		return nil, fmt.Errorf("catalog present but unreadable: %w", err)
	}
	cat, err := store.UnmarshalCatalog(data)
	if err != nil {
		return nil, fmt.Errorf("catalog present but unparseable: %w", err)
	}
	if err := catalogVersionErr(cat); err != nil {
		return nil, err
	}
	return cat, nil
}

// catalogVersionErr returns a non-nil error when the catalog's format version is newer than this build
// supports (a mirror/server version drift) — so the server refuses it rather than mis-reading a newer format.
func catalogVersionErr(cat *store.Catalog) error {
	if cat != nil && cat.Index != nil && cat.Index.Version > supportedCatalogVersion {
		return fmt.Errorf("catalog format version %d is newer than supported %d (mirror/server version drift); refusing to serve a partial read", cat.Index.Version, supportedCatalogVersion)
	}
	return nil
}

// ociblob fetches an update's raw metadata XML from the OCI registry: the manifest's metadata-layer digest
// resolved at load time -> GetBlob. MUStore.rawCache memoizes the result.
type ociblob struct {
	ctx        context.Context
	oci        *ocistore.Client
	metaDigest map[string]string // guid -> metadata layer digest
}

func (b *ociblob) blob(guid string) (string, error) {
	d := b.metaDigest[strings.ToLower(guid)]
	if d == "" {
		return "", nil
	}
	body, _, _, _, err := b.oci.GetBlobRange(b.ctx, d, "")
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	data, err := io.ReadAll(body)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// loadOCIStore builds an MUStore from an OCI registry repository ("updates from registry"): it lists the
// update artifacts (tags = GUIDs), reads each manifest's annotations to reconstruct the catalog entry (cheap —
// no blob pull), and defers the raw XML + payload to lazy blob fetches. Returns the store plus a
// filename -> content-blob-digest map the content handler Range-proxies for serving.
func loadOCIStore(ctx context.Context, oci *ocistore.Client) (*MUStore, map[string]string, string, error) {
	cat, cerr := fetchCatalog(ctx, oci)
	if cerr != nil {
		// _catalog present but unreadable or an unsupported format: do NOT fall back to the manifest walk —
		// its partial offer would look healthy while hiding the broken catalog (silent degradation). Serve an
		// empty store and return the error string so the operator flags the server Degraded (CatalogReadable=False).
		log.Printf("oci: CATALOG ERROR — %v; serving 0 updates (degraded), not a misleading partial walk", cerr)
		return buildMUStore(nil, &ociblob{ctx: ctx, oci: oci, metaDigest: map[string]string{}}), map[string]string{}, cerr.Error(), nil
	}
	// Fast path: the single catalog artifact (2 round-trips) instead of one GetManifest per update.
	if cat != nil && cat.Index != nil {
		meta := map[string]string{}
		for g, d := range cat.MetaDigests {
			meta[strings.ToLower(g)] = d
		}
		log.Printf("oci catalog loaded: %d entries, %d content files", len(cat.Index.Entries), len(cat.Content))
		st := buildMUStore(cat.Index.Entries, &ociblob{ctx: ctx, oci: oci, metaDigest: meta})
		st.channel = cat.Index.Channel
		return st, cat.Content, "", nil
	}
	// No _catalog artifact: fresh / catalogless store — walk one manifest per tag (slower).
	log.Printf("oci: no catalog artifact, walking manifests")
	tags, err := oci.ListTags(ctx)
	if err != nil {
		// An absent repository (the mirror has not published yet) is an EMPTY store, not a fatal error:
		// serve 0 updates instead of crash-looping. A restart (or a later load) picks up content once the
		// mirror publishes it.
		if errors.Is(err, errdef.ErrNotFound) || strings.Contains(err.Error(), "name unknown") || strings.Contains(err.Error(), "not known to registry") {
			log.Printf("oci: store empty (repository absent) — serving 0 updates until the mirror publishes")
			return buildMUStore(nil, &ociblob{ctx: ctx, oci: oci, metaDigest: map[string]string{}}), map[string]string{}, "", nil
		}
		return nil, nil, "", err
	}
	// Each update is its own manifest, so the catalog is one GetManifest per tag. Fetch them concurrently
	// (bounded pool) so a large catalog loads in seconds, not one slow serial walk. Results are kept in tag
	// order (distinct slice indices, no lock) to preserve the package-index numbering buildMUStore relies on.
	type res struct {
		entry         store.Entry
		metaDigest    string
		contentName   string
		contentDigest string
		contentSize   int64
		ok            bool
	}
	out := make([]res, len(tags))
	sem := make(chan struct{}, 32)
	var wg sync.WaitGroup
	for i, tag := range tags {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, tag string) {
			defer wg.Done()
			defer func() { <-sem }()
			manB, err := oci.GetManifest(ctx, tag)
			if err != nil {
				return
			}
			m, err := ocistore.ParseManifest(manB)
			if err != nil {
				return
			}
			r := res{entry: entryFromAnnotations(tag, m.Annotations), ok: true}
			if ml := m.MetadataLayer(); ml != nil {
				r.metaDigest = ml.Digest
			}
			if cl := m.ContentLayer(); cl != nil {
				if name := cl.Annotations[ocistore.AnnFilename]; name != "" {
					r.contentName, r.contentDigest, r.contentSize = name, cl.Digest, cl.Size
				}
			}
			out[i] = r
		}(i, tag)
	}
	wg.Wait()

	var entries []store.Entry
	metaDigest := map[string]string{}
	content := map[string]string{} // payload filename -> content blob digest
	for _, r := range out {
		if !r.ok {
			continue
		}
		e := r.entry
		if r.metaDigest != "" {
			metaDigest[strings.ToLower(e.GUID)] = r.metaDigest
		}
		if r.contentName != "" {
			content[r.contentName] = r.contentDigest
			e.Files = append(e.Files, store.FileRef{Name: r.contentName, Size: r.contentSize, InStore: true})
		}
		entries = append(entries, e)
	}
	return buildMUStore(entries, &ociblob{ctx: ctx, oci: oci, metaDigest: metaDigest}), content, "", nil
}

// entryFromAnnotations reconstructs a catalog Entry from a manifest's immutable annotations.
func entryFromAnnotations(tag string, ann map[string]string) store.Entry {
	e := store.Entry{
		GUID:    tag,
		Type:    ann[ocistore.AnnType],
		Title:   ann[ocistore.AnnTitle],
		KB:      ann[ocistore.AnnKB],
		Created: ann[ocistore.AnnPublished],
	}
	if r := ann[ocistore.AnnRevision]; r != "" {
		e.RevisionNumber, _ = strconv.Atoi(r)
	}
	e.Supersedes = splitCSVnonEmpty(ann[ocistore.AnnSupersedes])
	e.Prerequisites = splitCSVnonEmpty(ann[ocistore.AnnPrerequisites])
	e.BundledChildren = splitCSVnonEmpty(ann[ocistore.AnnBundledChildren])
	if s := ann[ocistore.AnnAtLeastOne]; s != "" {
		_ = json.Unmarshal([]byte(s), &e.AtLeastOne)
	}
	return e
}

func splitCSVnonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
