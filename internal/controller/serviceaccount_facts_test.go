package controller

import "testing"

func TestConnectionFacts(t *testing.T) {
	url, bindUser, bindDN, baseDN := connectionFacts("svc-keycloak", "CORP.CNDS.TEST", "cnds", "")
	if baseDN != "DC=corp,DC=cnds,DC=test" {
		t.Errorf("baseDN = %q", baseDN)
	}
	if bindUser != "svc-keycloak@corp.cnds.test" {
		t.Errorf("bindUser = %q", bindUser)
	}
	// bindDN must sit under the domain rootOU (where the agent places managed accounts), not CN=Users.
	if bindDN != "CN=svc-keycloak,OU=cnds,DC=corp,DC=cnds,DC=test" {
		t.Errorf("bindDN = %q", bindDN)
	}
	if url != "ldaps://corp.cnds.test:636" {
		t.Errorf("url = %q", url)
	}
	// Empty rootOU falls back to the default "cnds".
	if _, _, dn2, _ := connectionFacts("svc", "CORP.CNDS.TEST", "", ""); dn2 != "CN=svc,OU=cnds,DC=corp,DC=cnds,DC=test" {
		t.Errorf("default rootOU bindDN = %q", dn2)
	}

	// An explicit LDAPURL override wins; the identities still derive from realm+account.
	url, _, _, _ = connectionFacts("svc", "CORP.CNDS.TEST", "cnds", "ldap://dc.internal:389")
	if url != "ldap://dc.internal:389" {
		t.Errorf("override url = %q", url)
	}
}
