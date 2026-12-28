package controller

import (
	"slices"
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func fsmoContains(s []string, v string) bool {
	return slices.Contains(s, v)
}

// TestSplitFSMOStatusSettlesOnPlannedOwnerAmidStraggler proves the restore-wedge fix at the operator layer:
// when two DCs both report owning a role but one of them is its planned owner (here domaindns, planned on
// d-dc-1), splitFSMOStatus settles it on the planned owner — it authoritatively holds the role from its own
// writable copy; the co-claimer is a straggler whose replication has not caught up (in a restore, a temporary
// DC that never converges). It is NOT reported in flight: doing so would deadlock a restore / scale-down on
// the straggler. The role is removed from the straggler's fsmoRoles (no duplicate), and settled + in-flight
// still cover the seven FSMO roles exactly once.
func TestSplitFSMOStatusSettlesOnPlannedOwnerAmidStraggler(t *testing.T) {
	dcs := []sambav1.DomainControllerStatus{
		{Name: "d-dc-0", FSMORoles: []string{"schema", "pdc", "infrastructure", "domaindns", "forestdns"}},
		{Name: "d-dc-1", FSMORoles: []string{"naming", "rid", "domaindns"}}, // both claim domaindns (divergence)
	}
	assign := map[string]int{"schema": 0, "naming": 1, "pdc": 0, "rid": 1, "infrastructure": 0, "domaindns": 1, "forestdns": 0}

	moves := splitFSMOStatus(dcs, assign)

	if len(moves) != 0 {
		t.Fatalf("no role is in flight once its planned owner claims it, got %+v", moves)
	}
	if !fsmoContains(dcs[1].FSMORoles, "domaindns") {
		t.Fatalf("domaindns must settle on its planned owner d-dc-1, got %v", dcs[1].FSMORoles)
	}
	if fsmoContains(dcs[0].FSMORoles, "domaindns") {
		t.Fatalf("domaindns must be removed from the straggler d-dc-0 (no duplicate), got %v", dcs[0].FSMORoles)
	}
	total := len(moves)
	for _, dc := range dcs {
		total += len(dc.FSMORoles)
	}
	if total != 7 {
		t.Fatalf("settled (%d) + in-flight (%d) must cover the 7 roles, got %d", total-len(moves), len(moves), total)
	}
}

// TestSplitFSMOStatusPopulatesInFlight keeps coverage of the genuine in-flight path: a role no DC claims yet
// (a gap mid-move, before the planned owner has taken it) is reported in rolesInFlight toward its planned next
// holder, removed from every DC's settled fsmoRoles, and settled + in-flight still cover the seven exactly once.
func TestSplitFSMOStatusPopulatesInFlight(t *testing.T) {
	dcs := []sambav1.DomainControllerStatus{
		{Name: "d-dc-0", FSMORoles: []string{"schema", "pdc", "infrastructure", "forestdns"}},
		{Name: "d-dc-1", FSMORoles: []string{"naming", "rid"}}, // nobody claims domaindns yet (gap)
	}
	assign := map[string]int{"schema": 0, "naming": 1, "pdc": 0, "rid": 1, "infrastructure": 0, "domaindns": 1, "forestdns": 0}

	moves := splitFSMOStatus(dcs, assign)

	if len(moves) != 1 || moves[0].Role != "domaindns" {
		t.Fatalf("rolesInFlight must contain exactly domaindns, got %+v", moves)
	}
	if moves[0].NextHolder != "d-dc-1" {
		t.Fatalf("domaindns nextHolder = %q, want d-dc-1 (the planned owner)", moves[0].NextHolder)
	}
	for _, dc := range dcs {
		if fsmoContains(dc.FSMORoles, "domaindns") {
			t.Fatalf("domaindns must not be settled on %s while in flight, got %v", dc.Name, dc.FSMORoles)
		}
	}
	total := len(moves)
	for _, dc := range dcs {
		total += len(dc.FSMORoles)
	}
	if total != 7 {
		t.Fatalf("settled (%d) + in-flight (%d) must cover the 7 roles, got %d", total-len(moves), len(moves), total)
	}
}
