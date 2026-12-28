package directoryctl

import (
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func TestEvictTargetDeclared(t *testing.T) {
	dom := func(sets ...sambav1.DCSet) *sambav1.SambaDomain {
		return &sambav1.SambaDomain{Spec: sambav1.SambaDomainSpec{DCs: sets}}
	}
	cases := []struct {
		name     string
		d        *sambav1.SambaDomain
		deadHost string
		want     bool
	}{
		{"default set member", dom(), "dc-0", true},
		// A member scaled out of a set (count lowered) is still evictable: only the set must stay declared.
		{"scaled-down member of declared set", dom(sambav1.DCSet{Name: "dc", Count: 1}), "dc-1", true},
		{"named set member", dom(sambav1.DCSet{Name: "east", Count: 2}), "east-1", true},
		{"undeclared set refused", dom(sambav1.DCSet{Name: "east", Count: 2}), "evil-1", false},
		{"not a host form refused", dom(), "garbage", false},
		{"empty refused", dom(), "", false},
		{"wrong member on multi-set refused", dom(sambav1.DCSet{Name: "east", Count: 1}, sambav1.DCSet{Name: "west", Count: 1}), "north-0", false},
		{"second set member ok", dom(sambav1.DCSet{Name: "east", Count: 1}, sambav1.DCSet{Name: "west", Count: 1}), "west-0", true},
		// The human guard is spec-only: a DC whose set has left spec.dcs is NOT declared here, even if the
		// operator still lists it in status. That operator-managed case goes through evictTargetInStatus, gated
		// by the evict-managed marker in the agent's Reconcile — not through this anti-typo guard.
		{"set gone from spec refused by the human guard", dom(), "restoretmp2-0", false},
	}
	for _, c := range cases {
		if got := evictTargetDeclared(c.d, c.deadHost); got != c.want {
			t.Errorf("%s: evictTargetDeclared(%q)=%v, want %v", c.name, c.deadHost, got, c.want)
		}
	}
}

func TestEvictTargetInStatus(t *testing.T) {
	// domStatus builds a domain whose DC the operator lists in status.domainControllers (the operator-managed
	// retirement case: a scale-down surplus or the restore's temporary DC). name is the domain name.
	domStatus := func(name string, podNames ...string) *sambav1.SambaDomain {
		d := &sambav1.SambaDomain{}
		d.Name = name
		for _, n := range podNames {
			d.Status.DomainControllers = append(d.Status.DomainControllers, sambav1.DomainControllerStatus{Name: n})
		}
		return d
	}
	cases := []struct {
		name   string
		d      *sambav1.SambaDomain
		target string
		want   bool
	}{
		{"temp DC listed in status", domStatus("corp", "corp-restoretmp2-0"), "corp-restoretmp2-0", true},
		{"temp DC among others", domStatus("corp", "corp-dc-0", "corp-restoretmp2-0"), "corp-restoretmp2-0", true},
		{"not listed in status refused", domStatus("corp", "corp-dc-0"), "corp-evil-0", false},
		{"empty status refused", domStatus("corp"), "corp-dc-0", false},
	}
	for _, c := range cases {
		if got := evictTargetInStatus(c.d, c.target); got != c.want {
			t.Errorf("%s: evictTargetInStatus(%q)=%v, want %v", c.name, c.target, got, c.want)
		}
	}
}
