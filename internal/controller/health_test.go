package controller

import (
	"strings"
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func TestDomainHealth(t *testing.T) {
	serving := func(name string) dcObservation {
		return dcObservation{name: name, podPresent: true, reachable: true, ready: true}
	}
	cases := []struct {
		name        string
		obs         []dcObservation
		prov        bool
		want        sambav1.DomainHealth
		msgContains string
	}{
		{"not provisioned", []dcObservation{serving("corp-dc-0")}, false, sambav1.HealthUnknown, ""},
		{"no DCs", nil, true, sambav1.HealthUnknown, ""},
		{"all serving", []dcObservation{serving("corp-dc-0"), serving("corp-dc-1")}, true, sambav1.HealthOK, ""},
		{
			"one unreachable -> degraded",
			[]dcObservation{serving("corp-dc-0"), {name: "corp-dc-1", podPresent: true}},
			true, sambav1.HealthDegraded, "corp-dc-1: agent unreachable",
		},
		{
			"pod missing -> degraded",
			[]dcObservation{serving("corp-dc-0"), {name: "corp-dc-1"}},
			true, sambav1.HealthDegraded, "corp-dc-1: pod missing",
		},
		{
			"not ready -> degraded",
			[]dcObservation{serving("corp-dc-0"), {name: "corp-dc-1", podPresent: true, reachable: true}},
			true, sambav1.HealthDegraded, "corp-dc-1: not ready",
		},
		{
			"none serving -> critical",
			[]dcObservation{{name: "corp-dc-0", podPresent: true}, {name: "corp-dc-1"}},
			true, sambav1.HealthCritical, "no serving domain controller",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, msg := domainHealth(c.obs, c.prov)
			if got != c.want {
				t.Fatalf("health = %q, want %q (msg %q)", got, c.want, msg)
			}
			if c.msgContains != "" && !strings.Contains(msg, c.msgContains) {
				t.Fatalf("message %q does not contain %q", msg, c.msgContains)
			}
			if c.want == sambav1.HealthOK && msg != "" {
				t.Fatalf("OK health should have empty message, got %q", msg)
			}
		})
	}
}
