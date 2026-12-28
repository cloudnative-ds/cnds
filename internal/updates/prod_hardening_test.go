package updates

import (
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"testing"

	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

func toSet(ss []string) map[string]bool {
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return m
}

// TestOfferInvariantsRandomized is "poor-man's property-based testing" (no new dependency): over many random
// catalogs (software leaves + random supersedence + random 1-level bundles + random approvals), it asserts the
// offer-engine invariants that unit tests with fixed inputs miss:
//
//	INV1 monotonicity   : softwareLeaves(includeSuperseded=false) ⊆ softwareLeaves(true)
//	INV2 bundle-closed  : resolveApproved never contains a child without its parent, nor a parent without its children
//	INV3 offer soundness: approvedLeavesFor ⊆ (softLeaves ∩ approved) — never offer an unapproved or non-leaf update
func TestOfferInvariantsRandomized(t *testing.T) {
	rng := rand.New(rand.NewSource(1)) // deterministic seed → reproducible failures
	defer func(old bool) { includeSupersededFlag = old }(includeSupersededFlag)

	for iter := range 300 {
		n := 3 + rng.Intn(8)
		ids := make([]string, n)
		entries := make([]store.Entry, n)
		for i := range n {
			ids[i] = fmt.Sprintf("u%02d", i)
			entries[i] = store.Entry{GUID: ids[i], Type: "Software", KB: fmt.Sprintf("%07d", 5000000+i)}
		}
		// Random acyclic supersedence: an entry may supersede an EARLIER one.
		for i := 1; i < n; i++ {
			if rng.Intn(2) == 0 {
				entries[i].Supersedes = append(entries[i].Supersedes, ids[rng.Intn(i)])
			}
		}
		// Random 1-level bundles: a parent with one child (child not already parent/child).
		bundleChild := map[string][]string{}
		parentOf := map[string]string{}
		for i := 0; i+1 < n; i++ {
			c := ids[i+1]
			if rng.Intn(3) == 0 && parentOf[c] == "" && bundleChild[ids[i]] == nil && parentOf[ids[i]] == "" {
				bundleChild[ids[i]] = []string{c}
				parentOf[c] = ids[i]
				entries[i].BundledChildren = append(entries[i].BundledChildren, c)
			}
		}

		st := buildMUStore(entries, nil)
		g := st.buildGraph()

		// INV1
		includeSupersededFlag = false
		base := toSet(st.softwareLeaves(g))
		includeSupersededFlag = true
		withSup := toSet(st.softwareLeaves(g))
		for k := range base {
			if !withSup[k] {
				t.Fatalf("iter %d INV1: %q in softwareLeaves(false) but not (true)", iter, k)
			}
		}

		o := &muOffer{store: st, bundleChild: bundleChild, parentOf: parentOf}

		// INV2: approve a random subset by GUID, resolved set must be bundle-closed.
		var ga store.GroupApproval
		for _, id := range ids {
			if rng.Intn(2) == 0 {
				ga.GUIDs = append(ga.GUIDs, id)
			}
		}
		set := o.resolveApproved(ga)
		for gid := range set {
			if p := parentOf[gid]; p != "" && !set[p] {
				t.Fatalf("iter %d INV2: child %q in set without parent %q", iter, gid, p)
			}
			for _, c := range bundleChild[gid] {
				if !set[c] {
					t.Fatalf("iter %d INV2: parent %q in set without child %q", iter, gid, c)
				}
			}
		}

		// INV3: offered leaves are a subset of soft leaves AND of the approved set.
		o.softLeaves = st.softwareLeaves(g) // includeSuperseded=true here
		o.approvals = &store.Approvals{Version: 1}
		o.approvedByGroup = map[string]map[string]bool{store.ApprovalAllGroups: set}
		soft := toSet(o.softLeaves)
		for _, gid := range o.approvedLeavesFor("") {
			if !soft[gid] {
				t.Fatalf("iter %d INV3: offered %q is not a software leaf", iter, gid)
			}
			if !set[gid] {
				t.Fatalf("iter %d INV3: offered %q is not approved", iter, gid)
			}
		}
	}
}

// TestSoftwareLeavesSuperseded is the core of the "far-behind client" behaviour: a superseded software leaf is
// offered ONLY when includeSuperseded is set. Without it the server offers just the latest (a far-behind client
// then can't install an intermediate); with it the intermediate is served so the client can step up.
func TestSoftwareLeavesSuperseded(t *testing.T) {
	st := buildMUStore([]store.Entry{
		{GUID: "a", Type: "Software", Supersedes: []string{"b"}}, // current
		{GUID: "b", Type: "Software"},                            // superseded by a
	}, nil)
	g := st.buildGraph()
	defer func(old bool) { includeSupersededFlag = old }(includeSupersededFlag)

	includeSupersededFlag = false
	got := st.softwareLeaves(g)
	slices.Sort(got)
	if !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("includeSuperseded=false: got %v, want [a] (b is superseded, must be hidden)", got)
	}

	includeSupersededFlag = true
	got = st.softwareLeaves(g)
	slices.Sort(got)
	if !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("includeSuperseded=true: got %v, want [a b] (far-behind client needs the superseded leaf)", got)
	}
}

// TestResolveApprovedBundleExpansion: approving a bundle PARENT by KB must pull in its bundled CHILD, because
// the WUA only surfaces a deployable parent when its payload child is also offered.
func TestResolveApprovedBundleExpansion(t *testing.T) {
	st := buildMUStore([]store.Entry{
		{GUID: "parent", Type: "Software", KB: "5000001", BundledChildren: []string{"child"}},
		{GUID: "child", Type: "Software"},
	}, nil)
	o := &muOffer{
		store:       st,
		bundleChild: map[string][]string{"parent": {"child"}},
		parentOf:    map[string]string{"child": "parent"},
	}
	set := o.resolveApproved(store.GroupApproval{KBs: []string{"5000001"}})
	if !set["parent"] || !set["child"] {
		t.Fatalf("approving parent KB 5000001 must expand to parent+child; got %v", set)
	}

	// Approving the child's GUID directly must ALSO surface the parent (a forced child alone never appears).
	set = o.resolveApproved(store.GroupApproval{GUIDs: []string{"child"}})
	if !set["parent"] || !set["child"] {
		t.Fatalf("approving child GUID must pull in its parent; got %v", set)
	}
}

// TestCatalogVersionErr covers the #2 compat guard: a catalog stamped newer than supportedCatalogVersion is
// refused (so a mirror/server drift surfaces as Degraded instead of a silent partial read).
func TestCatalogVersionErr(t *testing.T) {
	if err := catalogVersionErr(nil); err != nil {
		t.Errorf("nil catalog: want nil, got %v", err)
	}
	if err := catalogVersionErr(&store.Catalog{Index: &store.Index{Version: supportedCatalogVersion}}); err != nil {
		t.Errorf("supported version %d: want nil, got %v", supportedCatalogVersion, err)
	}
	if err := catalogVersionErr(&store.Catalog{Index: &store.Index{Version: supportedCatalogVersion + 1}}); err == nil {
		t.Errorf("version %d (newer): want an error, got nil", supportedCatalogVersion+1)
	}
}
