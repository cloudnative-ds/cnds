package sysvolsync

import (
	"os"
	"path/filepath"
	"testing"
)

// TestManifestDiffApply round-trips a small tree: manifest the source, diff against an empty/old target,
// apply by fetching from the source, and confirm the target matches (content and mode). ACL xattrs are not
// asserted here (the test FS may not support user.* xattrs); the content/mode/delete logic is the core.
func TestManifestDiffApply(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()
	write := func(root, rel, content string, mode os.FileMode) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(src, "Policies/{G}/GPT.INI", "[General]\r\nVersion=3\r\n", 0o644)
	write(src, "Policies/{G}/Machine/Registry.pol", "PReg....", 0o644)
	write(src, "scripts/logon.bat", "echo hi", 0o644)
	// dst starts with a stale file (to be updated) and an orphan (to be removed).
	write(dst, "Policies/{G}/GPT.INI", "[General]\r\nVersion=1\r\n", 0o644)
	write(dst, "scripts/old.bat", "obsolete", 0o644)

	want, err := Manifest(src)
	if err != nil {
		t.Fatal(err)
	}
	// The manifest now carries directories too (Q-09): 3 files + 4 dirs (Policies, Policies/{G},
	// Policies/{G}/Machine, scripts).
	if files, dirs := countEntries(want); files != 3 || dirs != 4 {
		t.Fatalf("want 3 files + 4 dirs, got %d files + %d dirs: %+v", files, dirs, want)
	}
	have, err := Manifest(dst)
	if err != nil {
		t.Fatal(err)
	}
	fetch, remove := Diff(have, want)
	// To fetch: GPT.INI changed + Registry.pol and logon.bat new (3 files) + the new Machine dir (1 dir).
	if files, dirs := countEntries(fetch); files != 3 || dirs != 1 {
		t.Fatalf("want 3 files + 1 dir to fetch, got %d files + %d dirs: %+v", files, dirs, fetch)
	}
	if len(remove) != 1 || remove[0] != "scripts/old.bat" {
		t.Fatalf("want to remove scripts/old.bat, got %v", remove)
	}

	get := func(rel string) ([]byte, error) { return os.ReadFile(filepath.Join(src, filepath.FromSlash(rel))) }
	if err := Apply(dst, fetch, remove, get); err != nil {
		t.Fatal(err)
	}

	// dst now matches src, directories included.
	after, err := Manifest(dst)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(want) {
		t.Fatalf("after apply: want %d entries, got %d", len(want), len(after))
	}
	for i := range want {
		if after[i].Path != want[i].Path || after[i].SHA256 != want[i].SHA256 || after[i].IsDir != want[i].IsDir {
			t.Errorf("entry %d mismatch: %+v vs %+v", i, after[i], want[i])
		}
	}
	if _, err := os.Stat(filepath.Join(dst, "Policies/{G}/Machine")); err != nil {
		t.Errorf("replicated directory Policies/{G}/Machine missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "scripts/old.bat")); !os.IsNotExist(err) {
		t.Error("orphan scripts/old.bat not removed")
	}
	// A second diff is empty (idempotent).
	if f, r := Diff(after, want); len(f) != 0 || len(r) != 0 {
		t.Errorf("second diff not empty: fetch=%v remove=%v", f, r)
	}
}

func countEntries(es []Entry) (files, dirs int) {
	for _, e := range es {
		if e.IsDir {
			dirs++
		} else {
			files++
		}
	}
	return files, dirs
}

func TestManifestMissingRoot(t *testing.T) {
	m, err := Manifest(filepath.Join(t.TempDir(), "does-not-exist"))
	if err != nil {
		t.Fatalf("missing root should be empty, got %v", err)
	}
	if len(m) != 0 {
		t.Fatalf("want empty manifest, got %d", len(m))
	}
}
