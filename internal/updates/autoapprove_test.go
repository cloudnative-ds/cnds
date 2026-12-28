package updates

import (
	"testing"

	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// TestResolveApprovedByClassification locks #3: a classification rule approves exactly the software leaves
// whose prerequisite graph includes that classification's category GUID, and expands bundles — so a new update
// in the classification is picked up with no explicit KB.
func TestResolveApprovedByClassification(t *testing.T) {
	sec := store.ClassificationGUIDs["security updates"]
	crit := store.ClassificationGUIDs["critical updates"]
	st := buildMUStore([]store.Entry{
		{GUID: "secparent", Type: "Software", Prerequisites: []string{sec}, BundledChildren: []string{"secchild"}},
		{GUID: "secchild", Type: "Software"},
		{GUID: "critonly", Type: "Software", Prerequisites: []string{crit}},
		{GUID: "noclass", Type: "Software"},
		{GUID: "cat", Type: "Category", Prerequisites: []string{sec}}, // non-software: must be ignored
	}, nil)
	o := &muOffer{
		store:       st,
		bundleChild: map[string][]string{"secparent": {"secchild"}},
		parentOf:    map[string]string{"secchild": "secparent"},
	}

	set := o.resolveApproved(store.GroupApproval{Classifications: []string{"Security Updates"}})
	if !set["secparent"] || !set["secchild"] {
		t.Fatalf("security classification must approve the member leaf + its bundled child; got %v", set)
	}
	if set["critonly"] {
		t.Fatalf("a different classification's update must not be approved; got %v", set)
	}
	if set["noclass"] {
		t.Fatalf("an update with no classification prerequisite must not be approved; got %v", set)
	}
	if set["cat"] {
		t.Fatalf("a non-software entry must never be offered; got %v", set)
	}

	// An unknown classification name resolves to nothing (no GUID), approving no update.
	if set := o.resolveApproved(store.GroupApproval{Classifications: []string{"Does Not Exist"}}); len(set) != 0 {
		t.Fatalf("unknown classification must approve nothing; got %v", set)
	}

	// Case-insensitive name matching.
	if set := o.resolveApproved(store.GroupApproval{Classifications: []string{"security UPDATES"}}); !set["secparent"] {
		t.Fatalf("classification name matching must be case-insensitive; got %v", set)
	}
}
