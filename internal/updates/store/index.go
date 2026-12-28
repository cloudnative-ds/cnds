// Package store defines the native CNDS update-store layout that the Syncer writes to the S3 transit bucket
// and the airgapped update server reads. We own both ends, so the layout is purpose-built rather than a copy
// of the upsync C# store:
//
//	index.json          — the catalog: one Entry per update (identity, type, title/KB, prerequisites, bundle
//	                      children, supersedence, files), enough to build the offer graph without reading blobs
//	meta/<guid>.xml     — the raw <Update> metadata blob (fetched lazily by the server for offered updates)
//	content/<name>      — the signed payload (.cab/.msu), streamed to clients by Range
//
// The index carries everything needed for metadata decisions (graph, titles, leaf classification), so the
// server touches S3 only for the blobs it actually serves and the content clients download.
package store

import (
	"encoding/json"
	"strings"
	"time"
)

// Layout constants.
const (
	IndexKey      = "index.json"
	MetaPrefix    = "meta/"
	ContentPrefix = "content/"
)

// FileRef is one payload file of an update.
type FileRef struct {
	Name      string `json:"name"`
	DigestB64 string `json:"digest,omitempty"` // SHA1, base64 (as in the metadata)
	Size      int64  `json:"size,omitempty"`
	MUUrl     string `json:"muUrl,omitempty"`   // Microsoft CDN URL (resolved by the Syncer from GetUpdateData)
	InStore   bool   `json:"inStore,omitempty"` // true once the Syncer has copied it to content/<name>
}

// Entry is one update in the catalog.
type Entry struct {
	GUID            string     `json:"guid"`
	RevisionNumber  int        `json:"rev"`
	Type            string     `json:"type"` // Software|Category|Detectoid|Classification|Product|Driver
	Title           string     `json:"title,omitempty"`
	KB              string     `json:"kb,omitempty"`
	Prerequisites   []string   `json:"prereqs,omitempty"`
	AtLeastOne      [][]string `json:"atLeastOne,omitempty"`
	BundledChildren []string   `json:"bundled,omitempty"`
	Supersedes      []string   `json:"supersedes,omitempty"`   // updates this one replaces (from the metadata)
	SupersededBy    []string   `json:"supersededBy,omitempty"` // updates that replace this one (computed across the catalog)
	Created         string     `json:"created,omitempty"`      // publish date (metadata CreationDate); drives retention GC
	Files           []FileRef  `json:"files,omitempty"`
}

// MetaKey is the S3 key of an update's metadata blob. The GUID is lowercased so the key is canonical: some
// Microsoft category/update GUIDs are upper-case in the metadata, and S3 keys are case-sensitive, so storing
// and fetching must agree on one case (the server looks updates up by lower-cased GUID).
func MetaKey(guid string) string { return MetaPrefix + strings.ToLower(guid) + ".xml" }

// ContentKey is the S3 key of a payload file.
func ContentKey(name string) string { return ContentPrefix + name }

// Index is the whole catalog plus the sync anchors (for delta sync) and provenance.
type Index struct {
	Version         int       `json:"version"`
	SyncedAt        time.Time `json:"syncedAt"`
	CategoryAnchor  string    `json:"categoryAnchor,omitempty"`
	UpdateAnchor    string    `json:"updateAnchor,omitempty"`
	Products        []string  `json:"products,omitempty"`        // selection: mirrored product titles
	Classifications []string  `json:"classifications,omitempty"` // selection: mirrored classification titles
	// Channel is the lineage identifier the mirror stamps into the catalog (from the UpdateMirror's
	// update-channel label). It rides inside the signed _catalog artifact, so a server reading the store can
	// PROVE which channel/mirror it is serving (not just trust two hand-set labels), surviving replication to a
	// different registry. Empty when no channel is set.
	Channel string `json:"channel,omitempty"`
	// Run summary of the mirror run that wrote this index (surfaced in UpdateMirror.status so a run is not a
	// black box).
	LastRunMode     string  `json:"lastRunMode,omitempty"` // "full" | "incremental"
	DeltaCategories int     `json:"deltaCategories,omitempty"`
	DeltaUpdates    int     `json:"deltaUpdates,omitempty"`
	ContentBytes    int64   `json:"contentBytes,omitempty"` // bytes of payload streamed this run
	Entries         []Entry `json:"entries"`
}

// Marshal renders the index as pretty JSON.
func (ix *Index) Marshal() ([]byte, error) { return json.MarshalIndent(ix, "", "  ") }

// Unmarshal parses an index.json.
func Unmarshal(b []byte) (*Index, error) {
	var ix Index
	if err := json.Unmarshal(b, &ix); err != nil {
		return nil, err
	}
	return &ix, nil
}

// Catalog is the whole store published as ONE OCI artifact (tag "_catalog"), so the server builds its catalog
// from a single blob fetch instead of walking one manifest per update. It carries the full index plus the
// per-update blob digests the server needs to lazily fetch metadata XML and serve content by Range.
type Catalog struct {
	Index       *Index            `json:"index"`
	MetaDigests map[string]string `json:"metaDigests"` // lowercased GUID -> metadata (XML) blob digest
	Content     map[string]string `json:"content"`     // payload filename -> content (.cab) blob digest
}

// Marshal renders the catalog as compact JSON (it can be large; no indent).
func (c *Catalog) Marshal() ([]byte, error) { return json.Marshal(c) }

// UnmarshalCatalog parses a catalog blob.
func UnmarshalCatalog(b []byte) (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// ByGUID indexes the entries by GUID.
func (ix *Index) ByGUID() map[string]*Entry {
	m := make(map[string]*Entry, len(ix.Entries))
	for i := range ix.Entries {
		m[ix.Entries[i].GUID] = &ix.Entries[i]
	}
	return m
}
