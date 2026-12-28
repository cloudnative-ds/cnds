package serversync

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/cloudnative-ds/cnds/internal/updates/msmeta"
	"github.com/cloudnative-ds/cnds/internal/updates/sink"
	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// runStats are the per-run counters accumulated across the delta (structured, for logs/metrics).
type runStats struct {
	ContentFiles int
	ContentBytes int64
	Skipped      int
}

// MirrorToSink is the backend-agnostic mirror: it pulls the catalog from Microsoft (metadata from the SOAP
// sync, content streamed from the CDN URL) and hands each update to the Sink, which writes it directly to its
// destination (S3, OCI registry, or local dir). No backend is a transit for another.
//
// INCREMENTAL: it reads the destination's existing index and uses its MS-WSUSSS sync anchors to request only
// what CHANGED since the last run. Unchanged entries are reused as-is (not re-fetched, content not
// re-downloaded); only the delta is pulled + pushed. A fresh destination (no anchors) is a full sync — same
// code path. The anchor is the protocol's own delta cursor: a new month's update always comes back in the
// delta, so nothing is missed. Structured (slog) logging; a "mirror run complete" event carries the counters.
// MirrorToSink runs one mirror pass and returns the published Index (the run summary the mirror Job reports
// into UpdateMirror.status.lastRun, so the operator never reads the destination).
func (m *Mirror) MirrorToSink(ctx context.Context, sk sink.Sink, products, classifications []string, limit int, keepSuperseded time.Duration, channel string) (*store.Index, error) {
	start := time.Now()
	lg := slog.With("component", "mirror", "dest", sk.Name())
	var st runStats

	// Existing state at the destination -> anchors for a delta sync + entries to reuse.
	prev, _ := sk.Existing(ctx)
	var prevEntries []store.Entry
	catAnchor, updAnchor, mode := "", "", "full"
	if prev != nil {
		prevEntries = prev.Entries
		catAnchor, updAnchor, mode = prev.CategoryAnchor, prev.UpdateAnchor, "incremental"
		lg.Info("incremental: reusing existing catalog", "existing_entries", len(prevEntries))
	} else {
		lg.Info("full sync: no existing catalog at destination")
	}

	if _, err := m.client.Authenticate(ctx); err != nil {
		return nil, err
	}
	cfg, err := m.client.GetConfigData(ctx)
	if err != nil {
		return nil, err
	}
	lg.Info("upstream authenticated", "max_updates_per_request", cfg.MaxUpdatesPerRequest)

	// 1. Categories (taxonomy) — delta since the stored category anchor (all pages).
	cats, err := m.client.GetAllRevisions(ctx, true, nil, nil, catAnchor)
	if err != nil {
		return nil, fmt.Errorf("categories: %w", err)
	}
	deltaCats, err := m.sinkRefs(ctx, lg.With("phase", "categories"), sk, cats.Revisions, cfg.MaxUpdatesPerRequest, 0, &st)
	if err != nil {
		return nil, err
	}
	lg.Info("categories synced", "delta", len(deltaCats))

	// Resolve the selection against ALL categories (previous + delta): on a re-run the delta is usually empty
	// and the product/classification titles must still resolve.
	allCats := mergeEntries(nonSoftware(prevEntries), deltaCats)
	productGUIDs := resolveSelection(allCats, products)
	classifGUIDs := resolveClassifications(allCats, classifications)
	lg.Info("selection resolved", "product_cats", len(productGUIDs), "classification_cats", len(classifGUIDs))

	// 2. Updates under the selection — delta since the stored update anchor. The batch is the upstream request
	// cap (MaxUpdatesPerRequest); it no longer needs a memory clamp because sinkRefs streams each update's
	// metadata one at a time (see StreamUpdateData) rather than buffering the whole batch.
	updBatch := cfg.MaxUpdatesPerRequest
	upd, err := m.client.GetAllRevisions(ctx, false, productGUIDs, classifGUIDs, updAnchor)
	if err != nil {
		return nil, fmt.Errorf("GetRevisionIdList(updates): %w", err)
	}
	deltaUpd, err := m.sinkRefs(ctx, lg.With("phase", "updates"), sk, upd.Revisions, updBatch, limit, &st)
	if err != nil {
		return nil, err
	}

	// 3. Merge previous + delta, recompute supersedence, GC superseded content past the retention window,
	// finalize with the NEW anchors for the next run.
	merged := mergeEntries(prevEntries, append(deltaCats, deltaUpd...))
	computeSupersededBy(merged)
	gcContent, gcBytes := computeGC(merged, keepSuperseded) // marks the GC'd FileRefs InStore=false in merged
	ix := &store.Index{
		Version: 1, SyncedAt: time.Now().UTC(),
		CategoryAnchor: cats.Anchor, UpdateAnchor: upd.Anchor,
		Products: products, Classifications: classifications,
		Channel:     channel,
		LastRunMode: mode, DeltaCategories: len(deltaCats), DeltaUpdates: len(deltaUpd),
		ContentBytes: st.ContentBytes,
		Entries:      merged,
	}
	if err := sk.Finalize(ctx, ix, gcContent); err != nil {
		return nil, err
	}

	lg.Info("mirror run complete",
		"mode", mode, "total_entries", len(merged),
		"delta_categories", len(deltaCats), "delta_updates", len(deltaUpd),
		"content_files", st.ContentFiles, "content_bytes", st.ContentBytes,
		"gc_files", len(gcContent), "gc_bytes", gcBytes,
		"skipped", st.Skipped, "duration_s", int(time.Since(start).Seconds()))
	return ix, nil
}

// computeGC selects the content files to garbage-collect: the payload of updates that have been superseded for
// LONGER than keep (measured from the earliest superseding update's publish date). It marks each GC'd FileRef
// InStore=false in-place (so the published index reflects the removal) and returns the file names + total bytes.
// keep<=0 disables GC. An update whose superseding date is unknown is kept (conservative — never GC on a guess).
func computeGC(entries []store.Entry, keep time.Duration) (names []string, bytes int64) {
	if keep <= 0 {
		return nil, 0
	}
	cutoff := time.Now().UTC().Add(-keep)
	idx := make(map[string]int, len(entries))
	for i := range entries {
		idx[entries[i].GUID] = i
	}
	for i := range entries {
		e := &entries[i]
		if len(e.SupersededBy) == 0 {
			continue // not superseded — still current
		}
		var since time.Time // when it FIRST became superseded = earliest superseding publish date
		for _, sg := range e.SupersededBy {
			if j, ok := idx[sg]; ok {
				if d := parseUpdateDate(entries[j].Created); !d.IsZero() && (since.IsZero() || d.Before(since)) {
					since = d
				}
			}
		}
		if since.IsZero() || since.After(cutoff) {
			continue // unknown date, or superseded recently (within the window) — keep the content
		}
		for k := range e.Files {
			if e.Files[k].InStore {
				names = append(names, e.Files[k].Name)
				bytes += e.Files[k].Size
				e.Files[k].InStore = false // reflect the GC in the published index
			}
		}
	}
	return names, bytes
}

// parseUpdateDate parses a metadata CreationDate, tolerating the common shapes (RFC3339, date-only).
func parseUpdateDate(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// mergeEntries overlays delta onto base keyed by GUID (delta wins for a changed revision), appending new GUIDs.
func mergeEntries(base, delta []store.Entry) []store.Entry {
	if len(delta) == 0 {
		return base
	}
	out := make([]store.Entry, len(base))
	copy(out, base)
	idx := make(map[string]int, len(base))
	for i := range out {
		idx[out[i].GUID] = i
	}
	for _, e := range delta {
		if i, ok := idx[e.GUID]; ok {
			out[i] = e
		} else {
			idx[e.GUID] = len(out)
			out = append(out, e)
		}
	}
	return out
}

// nonSoftware returns the category/detectoid entries (the taxonomy used to resolve a selection).
func nonSoftware(entries []store.Entry) []store.Entry {
	var out []store.Entry
	for _, e := range entries {
		if e.Type != "Software" {
			out = append(out, e)
		}
	}
	return out
}

// sinkRefs mirrors refs to the sink in upstream-sized batches, each in TWO phases so memory stays constant per
// update regardless of batch size:
//
//	phase 1 — StreamUpdateData decodes the batch one update at a time; for each, we parse its entry and hand its
//	          (large) metadata XML to the sink (PutMetadata), then release the XML. Only small entries are kept.
//	phase 2 — with the batch's file-URL map now complete (URLs follow the updates in the response), we stream
//	          each update's content from the Microsoft CDN (PutContent), one file at a time.
//
// limit>0 caps the number of updates processed.
func (m *Mirror) sinkRefs(ctx context.Context, lg *slog.Logger, sk sink.Sink, refs []RevisionRef, batch, limit int, st *runStats) ([]store.Entry, error) {
	if batch <= 0 {
		batch = 50
	}
	var entries []store.Entry
	done := 0
	for i := 0; i < len(refs); i += batch {
		if limit > 0 && done >= limit {
			break
		}
		end := min(i+batch, len(refs))
		if limit > 0 && end-i > limit-done {
			end = i + (limit - done) // bounded run: don't over-fetch beyond the limit
		}

		// Phase 1 — stream metadata. Each update's XML is decoded, stored, and released inside the callback.
		var batchEntries []store.Entry
		fileURLs, err := m.client.StreamUpdateData(ctx, refs[i:end], func(meta UpdateMeta) error {
			if meta.XML == "" {
				return nil
			}
			if limit > 0 && done >= limit {
				return nil // bounded run: stop taking new updates (the rest of the stream is drained cheaply)
			}
			xmlStr := msmeta.DecodeMetadata([]byte(meta.XML))
			e, perr := entryFromBlob(xmlStr)
			if perr != nil {
				lg.Warn("skip update: parse error", "id", meta.ID, "err", perr)
				st.Skipped++
				return nil
			}
			if e.GUID == "" {
				e.GUID = meta.ID
				e.RevisionNumber = meta.RevisionNumber
			}
			if err := sk.PutMetadata(ctx, &e, []byte(xmlStr)); err != nil {
				return fmt.Errorf("sink metadata %s: %w", e.GUID, err)
			}
			batchEntries = append(batchEntries, e)
			done++
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("GetUpdateData batch %d: %w", i/batch, err)
		}

		// Phase 2 — resolve content from the now-complete URL map and stream each payload.
		urlByDigest := map[string]string{}
		for _, f := range fileURLs {
			if f.MUUrl != "" {
				urlByDigest[f.DigestB64] = f.MUUrl
			}
		}
		var kept []store.Entry // only updates whose content actually landed go in the catalog
		for k := range batchEntries {
			e := &batchEntries[k]
			contents := contentSources(e, urlByDigest) // sets FileRef MUUrl/InStore so the config + catalog match
			streamed, err := sk.PutContent(ctx, e, contents)
			if err != nil {
				// One update's content failing (a dead/unavailable file on the Microsoft CDN, or a persistent
				// 5xx that survived PushBlobStreaming's retries) must NOT abort the whole run. Log it, skip this
				// update — it is NOT added to the catalog, so the server never offers an update whose content it
				// lacks — and carry on. Every update that did land is still published.
				lg.Warn("skip update: content push failed", "guid", e.GUID, "kb", e.KB, "err", err)
				st.Skipped++
				continue
			}
			st.ContentBytes += streamed // bytes actually downloaded+stored; 0 when the content was already present
			st.ContentFiles += len(contents)
			kept = append(kept, *e)
		}
		entries = append(entries, kept...)
		lg.Info("progress", "done", end, "total", len(refs))
	}
	return entries, nil
}

// contentSources resolves each file's CDN URL and builds a streaming, SHA1-verifying content source. It also
// fills the entry's FileRef (MUUrl, InStore) so the published index reflects what the sink holds.
func contentSources(e *store.Entry, urlByDigest map[string]string) []sink.ContentSource {
	var out []sink.ContentSource
	for j := range e.Files {
		fr := &e.Files[j]
		if u := urlByDigest[fr.DigestB64]; u != "" {
			fr.MUUrl = u
		}
		if fr.MUUrl == "" {
			continue
		}
		fr.InStore = true
		url, name, size, dig := fr.MUUrl, fr.Name, fr.Size, fr.DigestB64
		out = append(out, sink.ContentSource{
			Name: name, Size: size, Digest: "sha1:" + dig,
			Open: func(ctx context.Context) (io.ReadCloser, error) { return openVerified(ctx, url, dig) },
		})
	}
	return out
}

// openVerified GETs url from the Microsoft CDN and returns a reader that verifies the payload's SHA1 (base64
// wantDigestB64, from the metadata) at EOF — so a corrupted/MITM'd download fails the stream before the sink
// commits it. (The Microsoft Authenticode signature on the .cab is the end-to-end gate at install; this is the
// mirror-side belt-and-suspenders, now done inline in the stream rather than against a temp file.)
func openVerified(ctx context.Context, url, wantDigestB64 string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := contentHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	return &verifyingReader{rc: resp.Body, h: sha1.New(), want: wantDigestB64}, nil
}

// verifyingReader streams rc, hashing as it goes, and returns an error at EOF if the SHA1 does not match want.
type verifyingReader struct {
	rc      io.ReadCloser
	h       hash.Hash
	want    string
	checked bool
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	n, err := v.rc.Read(p)
	if n > 0 {
		v.h.Write(p[:n])
	}
	if err == io.EOF && v.want != "" && !v.checked {
		v.checked = true
		if got := base64.StdEncoding.EncodeToString(v.h.Sum(nil)); got != v.want {
			return n, fmt.Errorf("content sha1 mismatch: got %s want %s", got, v.want)
		}
	}
	return n, err
}

func (v *verifyingReader) Close() error { return v.rc.Close() }
