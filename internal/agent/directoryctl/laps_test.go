package directoryctl

import (
	"strings"
	"testing"
)

// TestLAPSSchemaNaming locks the Windows LAPS naming convention: schema objects must be created with
// cn = "ms-LAPS-<X>" (hyphenated) but lDAPDisplayName = "msLAPS-<X>". A wrong cn ("msLAPS-<X>") makes the
// Windows LAPS client report ERROR_LAPS_SCHEMA_MISSING even though the attributes exist.
func TestLAPSSchemaNaming(t *testing.T) {
	attrs := []string{
		"Password", "PasswordExpirationTime", "EncryptedPassword", "EncryptedPasswordHistory",
		"EncryptedDSRMPassword", "EncryptedDSRMPasswordHistory", "CurrentPasswordVersion",
	}
	for _, a := range attrs {
		wantDN := "dn: CN=ms-LAPS-" + a + ",CN=Schema"
		if !strings.Contains(lapsSchemaLDIF, wantDN) {
			t.Errorf("schema LDIF missing %q (cn must be hyphenated ms-LAPS-*)", wantDN)
		}
		wantLDAP := "ldapDisplayName: msLAPS-" + a + "\n"
		if !strings.Contains(lapsSchemaLDIF, wantLDAP) {
			t.Errorf("schema LDIF missing %q (lDAPDisplayName must be msLAPS-*)", wantLDAP)
		}
	}
	// The old (buggy) hyphen-less cn must not reappear.
	if strings.Contains(lapsSchemaLDIF, "dn: CN=msLAPS-") {
		t.Error("schema LDIF still has a hyphen-less cn (CN=msLAPS-*): Windows LAPS will not find the schema")
	}
	// The control-access right also uses the hyphenated cn.
	if !strings.Contains(lapsExtendedRightsLDIF, "CN=ms-LAPS-Encrypted-Password-Attributes,CN=Extended-Rights") {
		t.Error("extended-right LDIF must use cn=ms-LAPS-Encrypted-Password-Attributes")
	}
	// The computer class links attributes by lDAPDisplayName (msLAPS-*), not cn.
	for _, a := range attrs {
		if !strings.Contains(lapsComputerLDIF, "mayContain: msLAPS-"+a+"\n") {
			t.Errorf("computer LDIF mayContain must reference lDAPDisplayName msLAPS-%s", a)
		}
	}
}

// TestLAPSDomainSubstitution checks the placeholder is fully rewritten to the domain root DN.
func TestLAPSDomainSubstitution(t *testing.T) {
	const base = "DC=e2e,DC=cnds,DC=test"
	for _, ldif := range []string{lapsExtendedRightsLDIF, lapsSchemaLDIF, lapsComputerLDIF} {
		out := strings.ReplaceAll(ldif, lapsDomainPlaceholder, base)
		if strings.Contains(out, lapsDomainPlaceholder) {
			t.Errorf("placeholder %q left after substitution", lapsDomainPlaceholder)
		}
		if !strings.Contains(out, "cn=configuration,"+base) {
			t.Errorf("substituted LDIF should contain cn=configuration,%s", base)
		}
	}
}

// TestLAPSFormatGUID checks the mixed-endian schemaIDGUID formatting (first three fields little-endian,
// last two big-endian).
func TestLAPSFormatGUID(t *testing.T) {
	b := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	got, err := lapsFormatGUID(b)
	if err != nil {
		t.Fatal(err)
	}
	const want = "04030201-0605-0807-090a-0b0c0d0e0f10"
	if got != want {
		t.Errorf("lapsFormatGUID = %q, want %q", got, want)
	}
	if _, err := lapsFormatGUID([]byte{0x00}); err == nil {
		t.Error("lapsFormatGUID should reject a non-16-byte input")
	}
}
