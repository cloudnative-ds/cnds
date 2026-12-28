package directoryctl

import "testing"

// TestIsInsufficientAccess locks the Q-04 restraint: only the documented LDAP insufficient-access refusal
// justifies a forced DNS-role seize; a transient/unreachable transfer error must not (split-brain).
func TestIsInsufficientAccess(t *testing.T) {
	seize := []string{
		"LDAP error 50 LDAP_INSUFFICIENT_ACCESS - <...fSMORoleOwner...>",
		"...Insufficient access rights to perform the operation...",
		"00002098: SecErr: DSID-..., problem 4003 (INSUFF_ACCESS_RIGHTS)",
	}
	noSeize := []string{
		"Failed to connect to ldap://dc-0: NT_STATUS_HOST_UNREACHABLE",
		"ldap_connection: connection refused",
		"drsException: DRS connection failed: timed out",
		"",
	}
	for _, s := range seize {
		if !isInsufficientAccess(s) {
			t.Errorf("isInsufficientAccess(%q) = false, want true (should seize)", s)
		}
	}
	for _, s := range noSeize {
		if isInsufficientAccess(s) {
			t.Errorf("isInsufficientAccess(%q) = true, want false (must NOT seize — split-brain risk)", s)
		}
	}
}
