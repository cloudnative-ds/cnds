package sysvolsync

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestWatchWakesOnBump checks the long-poll: a watch at the current generation blocks until a change
// bumps it, then returns the new generation (event-driven path), and a watch at a stale generation
// returns at once (the replica reconciles with a full pull rather than trusting a stale token).
func TestWatchWakesOnBump(t *testing.T) {
	n := NewNotifier()
	ts := httptest.NewServer(Handler(t.TempDir(), n))
	defer ts.Close()
	c := &Client{base: ts.URL, http: ts.Client()}

	// Stale token (0 != 1): immediate return.
	if g, err := c.Watch(context.Background(), 0); err != nil || g != n.Gen() {
		t.Fatalf("stale-token watch: g=%d err=%v, want %d", g, err, n.Gen())
	}

	// At the current generation: blocks until a bump.
	cur := n.Gen()
	go func() { time.Sleep(50 * time.Millisecond); n.Bump() }()
	start := time.Now()
	g, err := c.Watch(context.Background(), cur)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	if g <= cur {
		t.Fatalf("watch returned gen %d, want > %d", g, cur)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("watch took %v — did not wake on bump", elapsed)
	}
}

// TestPullRoundTrip serves a source tree with Handler and pulls it into a target with Client, over plain
// HTTP (mTLS is exercised by the e2e). It checks the whole serve->manifest->diff->fetch->apply path and
// idempotency.
func TestPullRoundTrip(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	mk := func(root, rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk(src, "Policies/{G}/GPT.INI", "Version=5")
	mk(src, "Policies/{G}/Machine/Registry.pol", "PReg-machine")
	mk(dst, "scripts/stale.bat", "old") // orphan on the replica

	ts := httptest.NewServer(Handler(src, NewNotifier()))
	defer ts.Close()
	c := &Client{base: ts.URL, http: ts.Client()}

	w, r, err := c.Pull(context.Background(), dst)
	if err != nil {
		t.Fatal(err)
	}
	// Directories are now carried too (Q-09): 2 files + 3 dirs (Policies, Policies/{G}, Policies/{G}/Machine)
	// written; the orphan file and its now-empty scripts dir removed.
	if w != 5 || r != 2 {
		t.Fatalf("want written=5 removed=2, got written=%d removed=%d", w, r)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "Policies/{G}/GPT.INI")); string(b) != "Version=5" {
		t.Errorf("GPT.INI not synced: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dst, "scripts/stale.bat")); !os.IsNotExist(err) {
		t.Error("orphan not removed")
	}
	// Second pull is a no-op.
	if w, r, err := c.Pull(context.Background(), dst); err != nil || w != 0 || r != 0 {
		t.Fatalf("second pull not idempotent: w=%d r=%d err=%v", w, r, err)
	}
}

// TestHandlerRejectsPathTraversal ensures the file endpoint cannot read outside the served root.
func TestHandlerRejectsPathTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(Handler(root, NewNotifier()))
	defer ts.Close()
	resp, err := http.Get(ts.URL + FilePath + "?path=../../../etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("path traversal not rejected: %s", resp.Status)
	}
}
