package updates

import (
	"reflect"
	"slices"
	"testing"

	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

func TestTargetGroupFromRequest(t *testing.T) {
	cases := map[string]string{
		`<x><targetGroupName>Pilote</targetGroupName></x>`:     "Pilote",
		`<x><targetGroupName>  Production  </targetGroupName>`: "Production",
		`<x><targetGroupName></targetGroupName></x>`:           "",
		`<x><targetGroupName/></x>`:                            "",
		`<x>no group here</x>`:                                 "",
	}
	for body, want := range cases {
		if got := targetGroupFromRequest(body); got != want {
			t.Errorf("targetGroupFromRequest(%q) = %q, want %q", body, got, want)
		}
	}
}

func TestApprovedLeavesFor(t *testing.T) {
	leaves := []string{"a", "b", "c"}

	// No policy: unmanaged, everything is offered.
	o := &muOffer{softLeaves: leaves}
	if got := o.approvedLeavesFor("Pilote"); !reflect.DeepEqual(got, leaves) {
		t.Fatalf("unmanaged: got %v, want all %v", got, leaves)
	}

	// Strict policy: "Pilote" gets {a}, every group ("*") gets {b}.
	o = &muOffer{
		softLeaves: leaves,
		approvals:  &store.Approvals{Version: 1},
		approvedByGroup: map[string]map[string]bool{
			"Pilote":                {"a": true},
			store.ApprovalAllGroups: {"b": true},
		},
	}
	check := func(group string, want []string) {
		t.Helper()
		got := o.approvedLeavesFor(group)
		slices.Sort(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("group %q: got %v, want %v", group, got, want)
		}
	}
	check("Pilote", []string{"a", "b"}) // group + all-groups
	check("Production", []string{"b"})  // only all-groups
	check("", []string{"b"})            // default/Unassigned: only all-groups
	// A group approved nothing and no "*" : nothing offered (strict). Re-test without "*".
	o.approvedByGroup = map[string]map[string]bool{"Pilote": {"a": true}}
	if got := o.approvedLeavesFor("Production"); len(got) != 0 {
		t.Errorf("strict empty group: got %v, want none", got)
	}
}
