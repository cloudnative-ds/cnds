// Package sink is the write-side abstraction of the update mirror: the mirror pulls updates from Microsoft once
// (metadata from the SOAP sync, content streamed from the CDN URL) and hands each to a Sink, which decides where
// it lands. One binary, three destinations — S3, OCI registry, or local filesystem — all written DIRECTLY from
// the Microsoft source, with no backend acting as a transit for another.
package sink

import (
	"context"
	"io"

	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// ContentSource is one payload file to store, streamed from its origin. Open is re-openable so a sink can
// stream without buffering and still retry from the start (the origin is a Microsoft CDN URL, or an S3 object —
// both re-GET-able); Digest/Size are the Microsoft-provided facts for verification and the OCI descriptor.
type ContentSource struct {
	Name   string
	Size   int64
	Digest string // Microsoft-authored digest (e.g. "sha1:...") for integrity verification
	Open   func(ctx context.Context) (io.ReadCloser, error)
}

// Sink is a mirror write destination. PutUpdate is called once per update (metadata + its content files);
// Finalize publishes the store-wide index/catalog at the end of a run. Implementations stream content and
// never buffer a whole .cab.
type Sink interface {
	// Name is the sink kind, for logs ("s3" | "oci" | "local").
	Name() string
	// Existing returns the index already published at this destination (entries + sync anchors), or (nil, nil)
	// if the destination is empty/fresh. The mirror uses its anchors for an incremental (delta) re-sync and
	// reuses its unchanged entries. An implementation may also remember its own extra state (e.g. the OCI
	// catalog's blob-digest maps) to carry forward at Finalize.
	Existing(ctx context.Context) (*store.Index, error)
	// PutMetadata stores one update's catalog entry + raw metadata XML, WITHOUT its content. Split from
	// PutContent so the mirror can hand off each update's (large) metadata during a streaming decode and release
	// it immediately, then stream the (small-keyed) content afterwards — constant memory regardless of batch
	// size. For OCI the manifest is NOT published here (it is published by PutContent, once, with all layers).
	PutMetadata(ctx context.Context, e *store.Entry, metaXML []byte) error
	// PutContent stores one update's content files and, for OCI, publishes its artifact manifest (config +
	// metadata layer recorded by PutMetadata + content layers). MUST be called once per update after its
	// PutMetadata, even with no content (so the manifest is published for content-less updates like categories).
	// Content already present at the destination (same file name, carried from Existing) is NOT re-streamed, so
	// any re-sync is cheap regardless of anchor state. Returns the bytes actually streamed (0 when all reused).
	PutContent(ctx context.Context, e *store.Entry, contents []ContentSource) (streamedBytes int64, err error)
	// PutUpdate stores one update whole (metadata then content) — PutMetadata + PutContent. For direct callers
	// and tests that have both at once; the mirror uses the split path.
	PutUpdate(ctx context.Context, e *store.Entry, metaXML []byte, contents []ContentSource) (streamedBytes int64, err error)
	// Finalize publishes the index (and, for OCI, the catalog artifact) for the whole store. gcContent lists
	// payload file names to garbage-collect (superseded past the retention window): the published catalog drops
	// them and the backend reclaims their storage. The index's FileRefs are already marked not-in-store for them.
	Finalize(ctx context.Context, ix *store.Index, gcContent []string) error
	// Close releases any resources.
	Close() error
}
