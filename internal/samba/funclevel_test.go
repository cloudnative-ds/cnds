package samba

import "testing"

func TestParseDomainLevels(t *testing.T) {
	out := `Domain and forest function level for domain 'DC=corp,DC=cnds,DC=test'

Forest function level: (Windows) 2012 R2
Domain function level: (Windows) 2012
Lowest function level of a DC: (Windows) 2008 R2
`
	domain, lowest := ParseDomainLevels(out)
	if domain != "2012" {
		t.Errorf("domain = %q, want 2012", domain)
	}
	if lowest != "2008_R2" {
		t.Errorf("lowestDC = %q, want 2008_R2", lowest)
	}
}

func TestFLRankOrdering(t *testing.T) {
	// A raise is a strict increase; the barrier needs lowest-DC >= target.
	if FLRank("2008_R2") >= FLRank("2012") || FLRank("2012") >= FLRank("2012_R2") || FLRank("2012_R2") >= FLRank("2016") {
		t.Error("functional levels not strictly ordered")
	}
	if FLRank("") != 0 || FLRank("bogus") != 0 {
		t.Error("empty/unknown level must rank 0")
	}
}

func TestFLProvisionTarget(t *testing.T) {
	cases := map[string]string{"2008_R2": "2008_R2", "2016": "2016", "2012": "2008_R2", "2012_R2": "2008_R2"}
	for in, want := range cases {
		if got := FLProvisionTarget(in); got != want {
			t.Errorf("FLProvisionTarget(%q) = %q, want %q", in, got, want)
		}
	}
	if FLProvisionable("2012") || FLProvisionable("2012_R2") {
		t.Error("2012/2012_R2 are not provisionable")
	}
}
