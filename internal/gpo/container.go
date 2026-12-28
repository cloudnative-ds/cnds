package gpo

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// NewGUID returns a GPO GUID in the AD form {UPPER-HEX}.
func NewGUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant
	return fmt.Sprintf("{%08X-%04X-%04X-%04X-%012X}",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ValidGUID reports whether s is a well-formed {UPPER-HEX} GPO GUID.
func ValidGUID(s string) bool {
	if len(s) != 38 || s[0] != '{' || s[37] != '}' {
		return false
	}
	for i, c := range s[1:37] {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !strings.ContainsRune("0123456789ABCDEFabcdef", c) {
			return false
		}
	}
	return true
}

// Version packs the user and machine version counters into the GPC versionNumber (user high 16 bits).
func Version(userVer, machineVer uint16) uint32 {
	return uint32(userVer)<<16 | uint32(machineVer)
}

// FileSysPath is the gPCFileSysPath value: \\<realm>\SysVol\<realm>\Policies\{GUID}.
func FileSysPath(realm, guid string) string {
	z := strings.ToLower(realm)
	return `\\` + z + `\SysVol\` + z + `\Policies\` + guid
}

// GPCDN is the DN of the groupPolicyContainer.
func GPCDN(guid, baseDN string) string {
	return "CN=" + guid + ",CN=Policies,CN=System," + baseDN
}

// AddLDIF builds the LDIF that creates the groupPolicyContainer and its User/Machine child containers.
// Values are plain (GUID, DN and path are controlled strings), displayName is base64-encoded.
func AddLDIF(guid, displayName, baseDN, realm string, version uint32) string {
	dn := GPCDN(guid, baseDN)
	var b strings.Builder
	fmt.Fprintf(&b, "dn: %s\n", dn)
	b.WriteString("objectClass: groupPolicyContainer\n")
	fmt.Fprintf(&b, "displayName:: %s\n", b64(displayName))
	fmt.Fprintf(&b, "gPCFileSysPath: %s\n", FileSysPath(realm, guid))
	b.WriteString("gPCFunctionalityVersion: 2\n")
	b.WriteString("flags: 0\n")
	fmt.Fprintf(&b, "versionNumber: %d\n", version)
	fmt.Fprintf(&b, "\ndn: CN=User,%s\nobjectClass: container\n", dn)
	fmt.Fprintf(&b, "\ndn: CN=Machine,%s\nobjectClass: container\n", dn)
	return b.String()
}

// SetVersionLDIF builds the LDIF that updates versionNumber on the GPC.
func SetVersionLDIF(guid, baseDN string, version uint32) string {
	return fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: versionNumber\nversionNumber: %d\n", GPCDN(guid, baseDN), version)
}

// GPTIni is the content of GPT.INI for a given version (CRLF line endings, as Windows expects).
func GPTIni(version uint32) string {
	return fmt.Sprintf("[General]\r\nVersion=%d\r\n", version)
}

// GPLink formats a gPLink value referencing this GPO (option 0 = linked, not enforced/disabled).
func GPLink(guid, baseDN string) string {
	return fmt.Sprintf("[LDAP://%s;0]", GPCDN(guid, baseDN))
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
