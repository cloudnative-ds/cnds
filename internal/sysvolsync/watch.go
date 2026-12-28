package sysvolsync

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/fsnotify/fsnotify"
)

// Notifier tracks a monotonically increasing generation of a watched tree. Any change bumps the
// generation and wakes every goroutine blocked in Wait. It backs the long-poll /sysvol/watch endpoint:
// a replica passes the generation it last saw and blocks until it differs. Safe for concurrent use.
type Notifier struct {
	mu  sync.Mutex
	gen uint64
	ch  chan struct{} // closed (and replaced) on each Bump; current waiters block on it
}

// NewNotifier starts the generation at 1, so a replica's initial since=0 always differs and returns at
// once (it pulls a full tree on startup regardless).
func NewNotifier() *Notifier { return &Notifier{gen: 1, ch: make(chan struct{})} }

// Bump advances the generation and wakes all waiters.
func (n *Notifier) Bump() {
	n.mu.Lock()
	n.gen++
	close(n.ch)
	n.ch = make(chan struct{})
	n.mu.Unlock()
}

// Gen returns the current generation.
func (n *Notifier) Gen() uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.gen
}

// Wait returns the current generation as soon as it differs from since, or when ctx is done (the caller
// sets the long-poll timeout through ctx). A since that does not match the current generation — because
// it advanced, or because the authority restarted and reset the counter — returns immediately, so the
// replica reconciles with a full pull rather than trusting a stale token.
func (n *Notifier) Wait(ctx context.Context, since uint64) uint64 {
	n.mu.Lock()
	if n.gen != since {
		g := n.gen
		n.mu.Unlock()
		return g
	}
	ch := n.ch
	n.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-ch:
	}
	return n.Gen()
}

// Watcher recursively watches a SYSVOL tree with inotify (via fsnotify) and bumps a Notifier on every
// change. fsnotify is not recursive, so it adds a watch per directory and installs one on each directory
// created later. Any watch error (including inotify queue overflow) also bumps, so a full pull reconciles
// whatever the event stream missed — the periodic full pull is the real guarantee; this only cuts latency.
type Watcher struct {
	root string
	n    *Notifier
	w    *fsnotify.Watcher
}

// NewWatcher creates the inotify watcher. If it fails (e.g. inotify unavailable), the caller runs without
// it and the replicas fall back to the periodic full pull.
func NewWatcher(root string, n *Notifier) (*Watcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	return &Watcher{root: root, n: n, w: w}, nil
}

// Run watches until ctx is done.
func (wt *Watcher) Run(ctx context.Context) {
	wt.addRecursive(wt.root)
	go func() { <-ctx.Done(); _ = wt.w.Close() }()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-wt.w.Events:
			if !ok {
				return
			}
			// A newly created directory must itself be watched, or writes under it would be missed.
			if ev.Op&fsnotify.Create != 0 {
				if fi, err := os.Stat(ev.Name); err == nil && fi.IsDir() {
					wt.addRecursive(ev.Name)
				}
			}
			wt.n.Bump()
		case _, ok := <-wt.w.Errors:
			if !ok {
				return
			}
			wt.n.Bump()
		}
	}
}

func (wt *Watcher) addRecursive(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = wt.w.Add(p)
		}
		return nil // best-effort: a vanished or unreadable dir must not abort the walk
	})
}
