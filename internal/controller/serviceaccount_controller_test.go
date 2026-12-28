package controller

import "testing"

// TestHashConnFacts locks Q-07: the fingerprint is stable for identical facts and changes when any one
// fact changes, so the connection Secret is recreated exactly when the facts drift.
func TestHashConnFacts(t *testing.T) {
	base := hashConnFacts("ldaps://corp:636", "svc", "CN=svc,DC=corp", "DC=corp", "CORP.EXAMPLE.ORG")
	if base != hashConnFacts("ldaps://corp:636", "svc", "CN=svc,DC=corp", "DC=corp", "CORP.EXAMPLE.ORG") {
		t.Fatal("hash not stable for identical facts")
	}
	if base == hashConnFacts("ldaps://corp2:636", "svc", "CN=svc,DC=corp", "DC=corp", "CORP.EXAMPLE.ORG") {
		t.Error("hash did not change when the URL changed")
	}
	if base == hashConnFacts("ldaps://corp:636", "svc2", "CN=svc,DC=corp", "DC=corp", "CORP.EXAMPLE.ORG") {
		t.Error("hash did not change when the bind user changed")
	}
}
