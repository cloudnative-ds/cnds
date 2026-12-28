package serversync

import (
	"testing"
	"time"

	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

func TestComputeGC(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-200 * 24 * time.Hour).Format(time.RFC3339) // superseding published 200d ago
	recent := now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)

	entries := []store.Entry{
		// old-CU: superseded by new-CU, which was published 200d ago → past a 90d window → GC its payload.
		{GUID: "old-cu", SupersededBy: []string{"new-cu"}, Files: []store.FileRef{{Name: "old.cab", Size: 100, InStore: true}}},
		// new-cu: current (not superseded), published long ago but that is irrelevant — keep.
		{GUID: "new-cu", Created: old, Files: []store.FileRef{{Name: "new.cab", Size: 200, InStore: true}}},
		// just-superseded: superseded by a CU published 10d ago → within a 90d window → keep.
		{GUID: "just-superseded", SupersededBy: []string{"newer"}, Files: []store.FileRef{{Name: "js.cab", Size: 50, InStore: true}}},
		{GUID: "newer", Created: recent, Files: []store.FileRef{{Name: "newer.cab", Size: 60, InStore: true}}},
		// unknown-date: superseded by a CU with no publish date → never GC on a guess.
		{GUID: "unknown-date", SupersededBy: []string{"nodate"}, Files: []store.FileRef{{Name: "ud.cab", Size: 70, InStore: true}}},
		{GUID: "nodate", Files: []store.FileRef{{Name: "nd.cab", Size: 80, InStore: true}}},
	}

	names, bytes := computeGC(entries, 90*24*time.Hour)

	if len(names) != 1 || names[0] != "old.cab" {
		t.Fatalf("expected GC of [old.cab], got %v", names)
	}
	if bytes != 100 {
		t.Fatalf("expected 100 bytes GC'd, got %d", bytes)
	}
	// The GC'd FileRef must be marked not-in-store in place (so the published index drops it).
	if entries[0].Files[0].InStore {
		t.Error("old-cu payload should be marked InStore=false after GC")
	}
	// Everything else untouched.
	for _, i := range []int{1, 2, 3, 4, 5} {
		if !entries[i].Files[0].InStore {
			t.Errorf("entry %q should keep its payload", entries[i].GUID)
		}
	}
}

func TestComputeGCDisabled(t *testing.T) {
	entries := []store.Entry{
		{GUID: "a", SupersededBy: []string{"b"}, Files: []store.FileRef{{Name: "a.cab", Size: 1, InStore: true}}},
		{GUID: "b", Created: time.Now().Add(-1000 * time.Hour).Format(time.RFC3339)},
	}
	if names, _ := computeGC(entries, 0); names != nil {
		t.Fatalf("keep<=0 must disable GC, got %v", names)
	}
	if !entries[0].Files[0].InStore {
		t.Error("disabled GC must not touch FileRefs")
	}
}
