// Package dcplan is the pure, dependency-light planning shared by the operator and the in-pod agent: how
// spec.dcs expands into an ordered list of DCs, and how FSMO roles map onto them. Both sides must agree
// exactly (the agent on each DC acts only on the roles planned for its own position, with no leader
// election), so the logic lives here once and imports only the API types.
package dcplan

import (
	"slices"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// Roles7 is the canonical ordered set of placeable FSMO roles: the five classic roles plus Samba's two DNS
// roles. The order is fixed so round-robin distribution is deterministic.
var Roles7 = []string{"schema", "naming", "pdc", "rid", "infrastructure", "domaindns", "forestdns"}

// ValidRole reports whether s is a placeable FSMO role.
func ValidRole(s string) bool {
	return slices.Contains(Roles7, s)
}

// DefaultName is the set name of the single DC synthesised when spec.dcs is empty: "dc", or "rdc" for a
// restored domain so the new DC does not collide with the "dc-0" already in the backup.
func DefaultName(d *sambav1.SambaDomain) string {
	if d.Spec.Restore != nil {
		return "rdc"
	}
	return "dc"
}

// Instance identifies one DC by its set, its index within the set, and its overall order (0 = provision
// root). It carries no Kubernetes objects, only position.
type Instance struct {
	Member string
	Local  int
	Global int
	// ReadOnly is true when this DC's set joins as a Read-Only Domain Controller (RODC): it holds no FSMO
	// role and is excluded from role distribution.
	ReadOnly bool
}

// Expand returns the ordered DCs of a domain. An empty set list yields a single DC named defaultName.
func Expand(sets []sambav1.DCSet, defaultName string) []Instance {
	if len(sets) == 0 {
		sets = []sambav1.DCSet{{Name: defaultName, Count: 1}}
	}
	var out []Instance
	g := 0
	for i := range sets {
		count := max(int(sets[i].Count), 1)
		for l := range count {
			out = append(out, Instance{Member: sets[i].Name, Local: l, Global: g, ReadOnly: sets[i].ReadOnly})
			g++
		}
	}
	return out
}

// Assign maps each FSMO role to the global index of the DC that should own it. Roles pinned on a set go to
// that set's DC (its local-0 instance); every unpinned role is spread round-robin across all DCs by global
// order. It is deterministic: the same spec always yields the same mapping, so every agent computes the
// same plan and exactly one DC targets each role. With a single DC all seven roles land on it.
func Assign(sets []sambav1.DCSet, defaultName string) map[string]int {
	insts := Expand(sets, defaultName)
	firstOfMember := map[string]int{}
	for _, in := range insts {
		if _, ok := firstOfMember[in.Member]; !ok {
			firstOfMember[in.Member] = in.Global // local 0 (count-1 sets have exactly this one)
		}
	}
	assigned := map[string]int{}
	for i := range sets {
		for _, r := range sets[i].Roles {
			if ValidRole(r) {
				assigned[r] = firstOfMember[sets[i].Name]
			}
		}
	}
	// FSMO roles only ever land on writable DCs — an RODC holds none. Spread unpinned roles round-robin over
	// the writable instances only. (A pinned role can never target a read-only set: CRD validation rejects it.)
	var writable []Instance
	for _, in := range insts {
		if !in.ReadOnly {
			writable = append(writable, in)
		}
	}
	if len(writable) == 0 {
		writable = insts // defensive only: a domain must keep a writable DC; never divide by zero
	}
	next := 0
	for _, r := range Roles7 {
		if _, pinned := assigned[r]; pinned {
			continue
		}
		assigned[r] = writable[next%len(writable)].Global
		next++
	}
	return assigned
}

// RoleMove is an FSMO role whose per-DC views disagree, so it is in flight rather than settled. Prev is the
// index of a DC still claiming it (-1 if none does yet), Next the planned owner's index.
type RoleMove struct {
	Role string
	Prev int
	Next int
}

// SplitFSMO classifies the seven FSMO roles into settled (owned by exactly one DC) and in-flight (claimed by
// several DCs, or none, during a move that is still replicating). claims[i] is what DC i reports owning from
// its own `fsmo show`. A role claimed by exactly one DC is settled on it (the live truth wins, even if that
// is not the planned owner). A role claimed by several DCs is settled on its planned owner as soon as that
// owner is one of the claimers — the planned owner read ownership from its own writable copy after the
// transfer, so it genuinely holds the role, and a co-claimer is only a DC whose replication has not caught up
// (in a restore, a disposable temporary DC that may never converge). Reporting such a role as in-flight
// forever would deadlock a scale-down or a restore on the straggler. A role with no claimer, or several
// claimers none of which is the planned owner, is in flight toward the DC `assign` plans for it. settled is
// indexed like claims; settled roles plus in-flight roles always cover Roles7 exactly once, and no role is
// ever settled on two DCs — the status never shows a duplicate.
func SplitFSMO(claims [][]string, assign map[string]int) (settled [][]string, inFlight []RoleMove) {
	claimers := map[string][]int{}
	for i, cs := range claims {
		for _, role := range cs {
			claimers[role] = append(claimers[role], i)
		}
	}
	settled = make([][]string, len(claims))
	for _, role := range Roles7 {
		cs := claimers[role]
		if len(cs) == 1 {
			settled[cs[0]] = append(settled[cs[0]], role)
			continue
		}
		next, planned := assign[role]
		// Several claimers including the planned owner: the planned owner authoritatively holds it; the others
		// are replication lag. Settle it there instead of waiting for the stragglers to agree.
		plannedClaims := false
		if planned {
			if slices.Contains(cs, next) {
				plannedClaims = true
			}
		}
		if plannedClaims {
			settled[next] = append(settled[next], role)
			continue
		}
		prev := -1
		for _, c := range cs {
			if c != next {
				prev = c
				break
			}
		}
		inFlight = append(inFlight, RoleMove{Role: role, Prev: prev, Next: next})
	}
	return settled, inFlight
}
