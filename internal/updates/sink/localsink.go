package sink

import (
	"context"
	"io"
	"os"
	"path/filepath"

	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// localSink writes the native store to a local directory (meta/<guid>.xml, content/<file>, index.json),
// streaming content to disk. Client-only: for a human running the binary on a machine with local storage (true
// full-airgap seed), it makes no sense for an ephemeral in-cluster CronJob pod.
type localSink struct{ root string }

// NewLocal builds a local-filesystem sink rooted at dir.
func NewLocal(dir string) Sink { return &localSink{root: dir} }

func (l *localSink) Name() string { return "local" }

// Existing reads a previously written index.json from the directory, or nil if none.
func (l *localSink) Existing(ctx context.Context) (*store.Index, error) {
	data, err := os.ReadFile(filepath.Join(l.root, filepath.FromSlash(store.IndexKey)))
	if err != nil {
		return nil, nil
	}
	return store.Unmarshal(data)
}

func (l *localSink) PutMetadata(ctx context.Context, e *store.Entry, metaXML []byte) error {
	if len(metaXML) > 0 {
		return l.write(store.MetaKey(e.GUID), func(w io.Writer) error { _, err := w.Write(metaXML); return err })
	}
	return nil
}

func (l *localSink) PutUpdate(ctx context.Context, e *store.Entry, metaXML []byte, contents []ContentSource) (int64, error) {
	if err := l.PutMetadata(ctx, e, metaXML); err != nil {
		return 0, err
	}
	return l.PutContent(ctx, e, contents)
}

func (l *localSink) PutContent(ctx context.Context, e *store.Entry, contents []ContentSource) (int64, error) {
	var streamed int64
	for _, c := range contents {
		// Idempotent content: if the file already exists on disk with the same size, skip the re-download.
		if fi, err := os.Stat(filepath.Join(l.root, filepath.FromSlash(store.ContentKey(c.Name)))); err == nil && fi.Size() == c.Size {
			continue
		}
		rc, err := c.Open(ctx)
		if err != nil {
			return streamed, err
		}
		err = l.write(store.ContentKey(c.Name), func(w io.Writer) error { _, err := io.Copy(w, rc); return err })
		_ = rc.Close()
		if err != nil {
			return streamed, err
		}
		streamed += c.Size
	}
	return streamed, nil
}

func (l *localSink) Finalize(ctx context.Context, ix *store.Index, gcContent []string) error {
	data, err := ix.Marshal()
	if err != nil {
		return err
	}
	// Publish the index first (it already drops the GC'd payloads), then reclaim their files.
	if err := l.write(store.IndexKey, func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
		return err
	}
	for _, name := range gcContent {
		p := filepath.Join(l.root, filepath.FromSlash(store.ContentKey(name)))
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (l *localSink) write(key string, fn func(io.Writer) error) error {
	p := filepath.Join(l.root, filepath.FromSlash(key))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return fn(f)
}

func (l *localSink) Close() error { return nil }
