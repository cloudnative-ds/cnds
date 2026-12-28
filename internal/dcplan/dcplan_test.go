package dcplan

import (
	"math/rand"
	"reflect"
	"slices"
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestSplitFSMOInvariant is the status invariant the user asked for: whatever the per-DC self-reports look
// like — duplicates, gaps, any disagreement during a move — SplitFSMO yields settled roles (each on exactly
// one DC, never a duplicate) plus in-flight roles, and together they account for the seven FSMO roles exactly
// once. A role is never both settled and in flight, and never settled on two DCs.
func TestSplitFSMOInvariant(t *testing.T) {
	for seed := range int64(300) {
		rng := rand.New(rand.NewSource(seed))
		nDC := 1 + rng.Intn(3) // 1..3 DCs
		assign := map[string]int{}
		for i, role := range Roles7 {
			assign[role] = i % nDC // a valid baseline partition (round-robin)
		}
		// Adversarial claims: each DC independently claims each role or not → duplicates and gaps both occur.
		claims := make([][]string, nDC)
		for _, role := range Roles7 {
			for d := range nDC {
				if rng.Intn(2) == 0 {
					claims[d] = append(claims[d], role)
				}
			}
		}
		settled, inFlight := SplitFSMO(claims, assign)
		if len(settled) != nDC {
			t.Fatalf("seed %d: settled has %d DCs, want %d", seed, len(settled), nDC)
		}
		seen := map[string]int{}
		for _, roles := range settled {
			for _, role := range roles {
				seen[role]++
			}
		}
		for _, m := range inFlight {
			seen[m.Role]++
			if m.Next < 0 || m.Next >= nDC {
				t.Fatalf("seed %d: in-flight role %q next=%d out of range", seed, m.Role, m.Next)
			}
		}
		if len(seen) != len(Roles7) {
			t.Fatalf("seed %d: %d distinct roles across settled+inflight, want 7 (claims=%v)", seed, len(seen), claims)
		}
		for _, role := range Roles7 {
			if seen[role] != 1 {
				t.Fatalf("seed %d: role %q accounted %d times (settled+inflight), want exactly 1", seed, role, seen[role])
			}
		}
	}
}

// TestSplitFSMOSettlesOnPlannedOwnerAmidStraggler is the restore wedge: a disposable temporary DC (index 0)
// never replicates the FSMO transfer, so it keeps claiming all seven roles from its stale local view, while
// the final DC (index 1, the planned owner) authoritatively holds them. The roles must settle on the final
// DC, not stay in flight forever — otherwise a restore (and a scale-down) deadlocks on the straggler.
func TestSplitFSMOSettlesOnPlannedOwnerAmidStraggler(t *testing.T) {
	assign := map[string]int{}
	for _, role := range Roles7 {
		assign[role] = 1 // the final DC is the planned owner of every role
	}
	claims := [][]string{append([]string(nil), Roles7...), append([]string(nil), Roles7...)} // both claim all 7
	settled, inFlight := SplitFSMO(claims, assign)
	if len(inFlight) != 0 {
		t.Fatalf("expected no in-flight roles once the planned owner claims them, got %v", inFlight)
	}
	if len(settled[0]) != 0 {
		t.Fatalf("straggler (temp) must hold no settled role, got %v", settled[0])
	}
	if len(settled[1]) != len(Roles7) {
		t.Fatalf("planned owner must settle all seven roles, got %v", settled[1])
	}
}

func names(insts []Instance) []string {
	out := make([]string, 0, len(insts))
	for _, in := range insts {
		out = append(out, in.Member)
	}
	return out
}

func TestExpandDefault(t *testing.T) {
	insts := Expand(nil, "dc")
	if len(insts) != 1 || insts[0] != (Instance{Member: "dc", Local: 0, Global: 0}) {
		t.Fatalf("empty -> %+v", insts)
	}
}

func TestExpandOrder(t *testing.T) {
	sets := []sambav1.DCSet{{Name: "core", Count: 1}, {Name: "edge", Count: 2}}
	got := Expand(sets, "dc")
	if g := names(got); !reflect.DeepEqual(g, []string{"core", "edge", "edge"}) {
		t.Fatalf("order %v", g)
	}
	if got[2].Global != 2 || got[2].Local != 1 {
		t.Fatalf("last instance %+v", got[2])
	}
}

func TestAssignExcludesRODC(t *testing.T) {
	// core (writable, global 0) + edge (read-only/RODC, globals 1,2). No FSMO role may land on the RODCs.
	sets := []sambav1.DCSet{
		{Name: "core", Count: 1},
		{Name: "edge", Count: 2, ReadOnly: true},
	}
	insts := Expand(sets, "dc")
	if insts[0].ReadOnly || !insts[1].ReadOnly || !insts[2].ReadOnly {
		t.Fatalf("ReadOnly not carried: %+v", insts)
	}
	a := Assign(sets, "dc")
	for _, r := range Roles7 {
		if a[r] != 0 {
			t.Fatalf("role %s -> global %d, want 0 (RODC edges must hold no FSMO)", r, a[r])
		}
	}
}

func TestAssignSingleDCStacks(t *testing.T) {
	a := Assign(nil, "dc")
	for _, r := range Roles7 {
		if a[r] != 0 {
			t.Fatalf("role %s -> %d, want 0 (all stack on the sole DC)", r, a[r])
		}
	}
}

func TestAssignPinnedAndDistributed(t *testing.T) {
	// core (global 0) pins pdc+rid; two edges (global 1,2) hold the rest, round-robin, deterministically.
	sets := []sambav1.DCSet{
		{Name: "core", Count: 1, Roles: []string{"pdc", "rid"}},
		{Name: "edge", Count: 2},
	}
	a := Assign(sets, "dc")
	if a["pdc"] != 0 || a["rid"] != 0 {
		t.Fatalf("pinned roles: pdc=%d rid=%d, want 0/0", a["pdc"], a["rid"])
	}
	// The five unpinned roles (schema, naming, infrastructure, domaindns, forestdns) spread over globals 0,1,2.
	counts := map[int]int{}
	for _, r := range Roles7 {
		counts[a[r]]++
	}
	// Every role is assigned exactly once overall.
	seen := map[string]bool{}
	for _, r := range Roles7 {
		if seen[r] {
			t.Fatalf("role %s assigned twice", r)
		}
		seen[r] = true
	}
	// Determinism: a second call yields the identical map.
	if b := Assign(sets, "dc"); !reflect.DeepEqual(a, b) {
		t.Fatal("Assign is not deterministic")
	}
	// Distribution reaches the edges, not only core.
	globals := make([]int, 0, len(counts))
	for g := range counts {
		globals = append(globals, g)
	}
	slices.Sort(globals)
	if len(globals) < 2 {
		t.Fatalf("roles not distributed across DCs: %v", counts)
	}
}
