package sink

import (
	"context"

	"github.com/cloudnative-ds/cnds/internal/updates/s3"
	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// s3Sink writes the native store (meta/<guid>.xml, content/<file>, index.json) straight to an S3 bucket,
// streaming content from its origin. The server reads the same bucket. No OCI involved.
type s3Sink struct{ st *s3.Store }

// NewS3 builds an S3 sink over an open bucket.
func NewS3(st *s3.Store) Sink { return &s3Sink{st: st} }

func (s *s3Sink) Name() string { return "s3" }

// Existing reads the published index.json (entries + anchors), or nil if the bucket has none yet. Content and
// metadata persist as their own keys (meta/, content/), so there is nothing extra to carry forward.
func (s *s3Sink) Existing(ctx context.Context) (*store.Index, error) {
	data, err := s.st.GetBytes(ctx, store.IndexKey)
	if err != nil {
		return nil, nil // no index yet
	}
	return store.Unmarshal(data)
}

func (s *s3Sink) PutMetadata(ctx context.Context, e *store.Entry, metaXML []byte) error {
	if len(metaXML) > 0 {
		return s.st.PutBytes(ctx, store.MetaKey(e.GUID), metaXML, "application/xml")
	}
	return nil
}

func (s *s3Sink) PutUpdate(ctx context.Context, e *store.Entry, metaXML []byte, contents []ContentSource) (int64, error) {
	if err := s.PutMetadata(ctx, e, metaXML); err != nil {
		return 0, err
	}
	return s.PutContent(ctx, e, contents)
}

func (s *s3Sink) PutContent(ctx context.Context, e *store.Entry, contents []ContentSource) (int64, error) {
	var streamed int64
	for _, c := range contents {
		// Idempotent content: if the object is already in the bucket with the same size, skip the re-download.
		if sz, ok := s.st.Stat(ctx, store.ContentKey(c.Name)); ok && sz == c.Size {
			continue
		}
		rc, err := c.Open(ctx)
		if err != nil {
			return streamed, err
		}
		err = s.st.Put(ctx, store.ContentKey(c.Name), rc, c.Size, "application/octet-stream")
		_ = rc.Close()
		if err != nil {
			return streamed, err
		}
		streamed += c.Size
	}
	return streamed, nil
}

func (s *s3Sink) Finalize(ctx context.Context, ix *store.Index, gcContent []string) error {
	data, err := ix.Marshal()
	if err != nil {
		return err
	}
	// Publish the index first (it already drops the GC'd payloads), then reclaim their objects.
	if err := s.st.PutBytes(ctx, store.IndexKey, data, "application/json"); err != nil {
		return err
	}
	for _, name := range gcContent {
		if err := s.st.Delete(ctx, store.ContentKey(name)); err != nil {
			return err
		}
	}
	return nil
}

func (s *s3Sink) Close() error { return nil }
