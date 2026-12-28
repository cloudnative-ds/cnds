// Package fsmomodel is a bounded exhaustive model-checker (a mini-TLC written in Go) for the CNDS FSMO
// ownership protocol — the multi-DC role handoff implemented by the FSMO reconciler
// (internal/agent/directoryctl/fsmo.go), the graceful scale-down (internal/controller/sambadomain_controller.go)
// and the eviction / migration-source decommission (internal/agent/directoryctl/evict.go).
//
// It verifies the DESIGN (the abstract protocol), not the Go implementation: TLA+-style, it enumerates EVERY
// reachable state over a small bound (N DCs, K roles, each DC up|partitioned|dead) and asserts two kinds of
// property — SAFETY (nothing bad: no split-brain) and LIVENESS (something good eventually: no role is stranded
// on a dead DC forever). The protocol's moves:
//
//	transfer : graceful, both the current owner and the target must be UP (reachable) — the role moves atomically.
//	seize    : forced; takes a role whose owner is DEAD (its stale metadata is removed). NEVER from a merely
//	           unreachable (partitioned) owner — seizing a role whose owner is actually alive is exactly the
//	           split-brain that the no-auto-seize stance forbids.
//
// Three seize modes let the checker pin the rule from both sides:
//
//	seizeNone — never seize (only graceful transfer). SAFE but NOT LIVE: a role on a dead owner can never move
//	            to a live DC. This is the real liveness gap behind the takeover wedge — the operator transfers
//	            FSMO while the source is up, but if the source dies/leaves before the transfer finishes there is
//	            nothing to seize it, so the role is stranded (TestFSMONoSeizeStrandsRole). The fix is not to make
//	            the operator seize on its own (that cannot tell dead from partitioned — see seizePartitioned) but
//	            to let an admin assert "this source is dead" and have a survivor seize it, exactly the DEAD-owner
//	            seize this model's correct rule already assumes.
//	seizeDead — seize only from a DEAD owner (the real rule). SAFE and LIVE.
//	seizePartitioned — the buggy variant: also seize from a partitioned (live-but-unreachable) owner. REACHES
//	            split-brain — the negative control proving the no-auto-seize rule is load-bearing.
package fsmomodel

import "testing"

type seizeMode int

const (
	seizeNone        seizeMode = iota // graceful transfer only
	seizeDead                         // + seize from a DEAD owner (the correct rule)
	seizePartitioned                  // + also seize from a partitioned owner (the buggy variant)
)

// Node liveness states, and the model bounds.
const (
	nodeUp = iota
	nodePart
	nodeDead
	nDC   = 3 // bound: number of DCs
	kRole = 2 // bound: number of FSMO roles (bits in the claim mask)
)

// state is comparable (fixed-size arrays), so it is usable directly as a visited-set map key.
type state struct {
	dc    [nDC]int   // nodeUp | nodePart | nodeDead
	claim [nDC]uint8 // bitmask: bit r set => DC i is recorded as the holder of role r
}

func live(s int) bool { return s == nodeUp || s == nodePart }

// liveClaimants counts the LIVE DCs that claim role r. >1 == split-brain.
func liveClaimants(s state, r int) int {
	n := 0
	for i := range nDC {
		if live(s.dc[i]) && s.claim[i]&(1<<r) != 0 {
			n++
		}
	}
	return n
}

func splitBrain(s state) bool {
	for r := range kRole {
		if liveClaimants(s, r) > 1 {
			return true
		}
	}
	return false
}

// successors returns every state reachable from s by one protocol step, under the given seize mode.
func successors(s state, mode seizeMode) []state {
	var out []state
	add := func(ns state) { out = append(out, ns) }

	for i := range nDC {
		// Node transitions. A dead node is terminal (a decommissioned DC does not come back as itself).
		switch s.dc[i] {
		case nodeUp: // may partition or die unexpectedly
			ns := s
			ns.dc[i] = nodePart
			add(ns)
			ns = s
			ns.dc[i] = nodeDead
			add(ns)
		case nodePart: // may heal or die
			ns := s
			ns.dc[i] = nodeUp
			add(ns)
			ns = s
			ns.dc[i] = nodeDead
			add(ns)
		}
	}

	for r := range kRole {
		bit := uint8(1 << r)
		holder := -1
		for i := range nDC {
			if s.claim[i]&bit != 0 {
				holder = i
				break
			}
		}
		for to := range nDC {
			if s.dc[to] != nodeUp || holder == to {
				continue
			}
			// Graceful transfer: the current owner must be reachable (up); it relinquishes as the target takes.
			if holder >= 0 && s.dc[holder] == nodeUp {
				ns := s
				ns.claim[holder] &^= bit
				ns.claim[to] |= bit
				add(ns)
			}
			// Seize, per mode. Correct only from a DEAD owner (its metadata is removed). The buggy variant also
			// seizes from a partitioned owner, which keeps its claim — the split-brain.
			if holder >= 0 {
				ownerDead := s.dc[holder] == nodeDead
				ownerPart := s.dc[holder] == nodePart
				seizeDeadOK := mode != seizeNone && ownerDead
				seizePartOK := mode == seizePartitioned && ownerPart
				if seizeDeadOK || seizePartOK {
					ns := s
					if ownerDead {
						ns.claim[holder] &^= bit // dead owner's metadata removed by the seize (remove-other-dead-server)
					}
					// A partitioned owner cannot be reached, so it keeps its claim — the split-brain.
					ns.claim[to] |= bit
					add(ns)
				}
			}
		}
	}
	return out
}

// reachable returns the whole reachable state set from the initial state under the given seize mode. Initial:
// dc0 is UP and holds every role (a fresh domain, or a joined forest's source DC, pins all FSMO on one DC);
// the others are UP replicas (the cnds DCs that must take the roles over).
func reachable(mode seizeMode) map[state]bool {
	var init state
	for i := range nDC {
		init.dc[i] = nodeUp
	}
	init.claim[0] = uint8((1 << kRole) - 1)
	seen := map[state]bool{init: true}
	queue := []state{init}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for _, ns := range successors(s, mode) {
			if !seen[ns] {
				seen[ns] = true
				queue = append(queue, ns)
			}
		}
	}
	return seen
}

// placeable reports whether, from state s, some reachable state has a LIVE claimant of role r — i.e. the
// protocol can still get the role onto a live DC. If not, r is stranded in s (a liveness failure).
func placeable(s state, r int, mode seizeMode) bool {
	seen := map[state]bool{s: true}
	queue := []state{s}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if liveClaimants(cur, r) >= 1 {
			return true
		}
		for _, ns := range successors(cur, mode) {
			if !seen[ns] {
				seen[ns] = true
				queue = append(queue, ns)
			}
		}
	}
	return false
}

// firstSplitBrain returns a reachable split-brain state, if any.
func firstSplitBrain(mode seizeMode) *state {
	for s := range reachable(mode) {
		if splitBrain(s) {
			v := s
			return &v
		}
	}
	return nil
}

func hasLiveDC(s state) bool {
	for i := range nDC {
		if live(s.dc[i]) {
			return true
		}
	}
	return false
}

// firstStranded returns a reachable state in which some role has no live claimant and can never regain one
// (stranded), if any — a liveness failure. It only counts states where a live DC EXISTS to hold the role:
// if every DC is dead the domain is a total outage, unrecoverable by any protocol and not what this checks.
func firstStranded(mode seizeMode) (*state, int) {
	for s := range reachable(mode) {
		if !hasLiveDC(s) {
			continue
		}
		for r := range kRole {
			if liveClaimants(s, r) == 0 && !placeable(s, r, mode) {
				v := s
				return &v, r
			}
		}
	}
	return nil, -1
}

// --- SAFETY -----------------------------------------------------------------------------------------------

// TestFSMONoSplitBrain: with the real rule (seize only from a DEAD owner), NO reachable state has two live
// claimants of a role — bounded-exhaustive proof of split-brain freedom for the design.
func TestFSMONoSplitBrain(t *testing.T) {
	if v := firstSplitBrain(seizeDead); v != nil {
		t.Fatalf("split-brain reachable under the CORRECT rule: %+v", *v)
	}
	t.Logf("no split-brain across %d reachable states (N=%d DCs, K=%d roles)", len(reachable(seizeDead)), nDC, kRole)
}

// TestFSMOBuggySeizeIsUnsafe (negative control): a variant that seizes from a partitioned (live-but-unreachable)
// owner DOES reach a split-brain state — proving the no-auto-seize rule is load-bearing and the checker sees it.
func TestFSMOBuggySeizeIsUnsafe(t *testing.T) {
	if firstSplitBrain(seizePartitioned) == nil {
		t.Fatal("expected the buggy seize-from-partitioned variant to reach split-brain, but none was found")
	}
}

// --- LIVENESS ---------------------------------------------------------------------------------------------

// TestFSMONoSeizeStrandsRole models the takeover wedge (finding #2): with transfer only and NO seize, a role
// whose owner has died is stranded — no reachable state puts it back on a live DC. This is exactly what happens
// when a migration source DC leaves/dies before its FSMO roles have transferred and nothing may seize them.
func TestFSMONoSeizeStrandsRole(t *testing.T) {
	s, r := firstStranded(seizeNone)
	if s == nil {
		t.Fatal("expected transfer-only (no seize) to strand a role on a dead owner, but none was found")
	}
	t.Logf("role %d stranded under seize-none as expected: %+v", r, *s)
}

// TestFSMOSeizeFromDeadIsLive proves the fix: once a DEAD owner's role may be seized (which the explicit
// migration-source decommission, and eviction, do — an admin asserts the owner is gone), NO role is ever
// stranded. Every reachable state can still place every role on a live DC. Safety (above) AND liveness hold
// together under the one rule: seize only from a dead owner.
func TestFSMOSeizeFromDeadIsLive(t *testing.T) {
	if s, r := firstStranded(seizeDead); s != nil {
		t.Fatalf("role %d stranded under the correct seize-from-dead rule: %+v", r, *s)
	}
	t.Logf("no role stranded across %d reachable states under seize-from-dead", len(reachable(seizeDead)))
}
