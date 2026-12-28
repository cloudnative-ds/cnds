package directoryctl

import (
	"encoding/json"
	"strings"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	gpo "github.com/cloudnative-ds/cnds/internal/gpo"
)

// Machine (HKLM) registry locations of the typed Security Options. They live OUTSIDE the managed \Policies\
// hive — which is exactly why they tattoo — so cnds writes them as explicit values and relies on the
// admin setting a non-hardened value (not removing the field) to un-tattoo. See gpo-ou-findings #4.
const (
	soLsaKey       = `System\CurrentControlSet\Control\Lsa`
	soMSV10Key     = `System\CurrentControlSet\Control\Lsa\MSV1_0`
	soLanmanWksKey = `System\CurrentControlSet\Services\LanmanWorkstation\Parameters`
	soLanManSrvKey = `System\CurrentControlSet\Services\LanManServer\Parameters`
)

// securityOptionEntries renders the typed SecurityOptions as explicit Machine REG_DWORD entries. A nil field
// is not managed; a set field is always written with an explicit value.
func securityOptionEntries(o *sambav1.SecurityOptions) []gpo.Entry {
	if o == nil {
		return nil
	}
	dword := func(key, name string, data int) gpo.Entry {
		return gpo.Entry{Key: key, ValueName: name, Class: "MACHINE", Type: "REG_DWORD", Data: data}
	}
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	var out []gpo.Entry
	if o.SMBSigningClient != nil {
		out = append(out, dword(soLanmanWksKey, "RequireSecuritySignature", b2i(*o.SMBSigningClient)))
	}
	if o.SMBSigningServer != nil {
		out = append(out, dword(soLanManSrvKey, "RequireSecuritySignature", b2i(*o.SMBSigningServer)))
	}
	if o.LMCompatibilityLevel != nil {
		out = append(out, dword(soLsaKey, "LmCompatibilityLevel", int(*o.LMCompatibilityLevel)))
	}
	if o.OutgoingNTLMTraffic != nil {
		out = append(out, dword(soMSV10Key, "RestrictSendingNTLMTraffic", int(*o.OutgoingNTLMTraffic)))
	}
	return out
}

// mergeSecurityOptions appends the typed SecurityOptions entries to the raw registry passthrough, returning the
// combined policy.json for rendering. The passthrough is parsed only to re-serialize the union; an empty
// passthrough with options set yields a policy.json carrying just the options.
func mergeSecurityOptions(passthrough []byte, o *sambav1.SecurityOptions) ([]byte, error) {
	extra := securityOptionEntries(o)
	if len(extra) == 0 {
		return passthrough, nil
	}
	entries := make([]gpo.Entry, 0, len(extra))
	if len(strings.TrimSpace(string(passthrough))) > 0 {
		if err := json.Unmarshal(passthrough, &entries); err != nil {
			return nil, err
		}
	}
	entries = append(entries, extra...)
	return json.Marshal(entries)
}
