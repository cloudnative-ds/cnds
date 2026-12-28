package directoryctl

import (
	"encoding/json"
	"strings"
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	gpo "github.com/cloudnative-ds/cnds/internal/gpo"
)

func pi32(i int32) *int32 { return new(i) }

func TestSecurityOptionEntries(t *testing.T) {
	o := &sambav1.SecurityOptions{
		SMBSigningClient:     new(true),
		SMBSigningServer:     new(false),
		LMCompatibilityLevel: pi32(5),
		OutgoingNTLMTraffic:  pi32(2),
	}
	got := securityOptionEntries(o)
	if len(got) != 4 {
		t.Fatalf("want 4 entries, got %d", len(got))
	}
	for _, e := range got {
		if e.Class != "MACHINE" || e.Type != "REG_DWORD" {
			t.Errorf("entry %s\\%s not a MACHINE REG_DWORD", e.Key, e.ValueName)
		}
	}
	// Spot-check the hardened client-signing value is 1 and the explicit-off server-signing value is 0.
	find := func(key, name string) gpo.Entry {
		for _, e := range got {
			if e.Key == key && e.ValueName == name {
				return e
			}
		}
		t.Fatalf("entry %s\\%s not rendered", key, name)
		return gpo.Entry{}
	}
	if v := find(soLanmanWksKey, "RequireSecuritySignature").Data; v != 1 {
		t.Errorf("client signing = %v, want 1", v)
	}
	if v := find(soLanManSrvKey, "RequireSecuritySignature").Data; v != 0 {
		t.Errorf("server signing (explicit off) = %v, want 0", v)
	}
	if v := find(soLsaKey, "LmCompatibilityLevel").Data; v != 5 {
		t.Errorf("LmCompatibilityLevel = %v, want 5", v)
	}

	// nil options / nil fields render nothing.
	if securityOptionEntries(nil) != nil {
		t.Error("nil SecurityOptions should render no entries")
	}
	if n := len(securityOptionEntries(&sambav1.SecurityOptions{})); n != 0 {
		t.Errorf("empty SecurityOptions should render 0 entries, got %d", n)
	}
}

func TestMergeSecurityOptionsRendersToPReg(t *testing.T) {
	// A passthrough entry plus the typed options must combine and ENCODE to Registry.pol (proves Data=int
	// survives the JSON round-trip and the PReg encoder — the real wire path).
	passthrough, _ := json.Marshal([]gpo.Entry{
		{Key: `Software\Policies\Mozilla\Firefox`, ValueName: "DisableTelemetry", Class: "MACHINE", Type: "REG_DWORD", Data: 1},
	})
	o := &sambav1.SecurityOptions{LMCompatibilityLevel: pi32(5), SMBSigningClient: new(true)}
	merged, err := mergeSecurityOptions(passthrough, o)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	var entries []gpo.Entry
	if err := json.Unmarshal(merged, &entries); err != nil {
		t.Fatalf("merged is not valid policy.json: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("want 3 merged entries (1 passthrough + 2 options), got %d", len(entries))
	}
	b, err := gpo.EncodeRegistryPol(entries, "MACHINE")
	if err != nil {
		t.Fatalf("EncodeRegistryPol on merged content: %v", err)
	}
	if len(b) < 8 || string(b[:4]) != "PReg" {
		t.Errorf("rendered bytes are not a PReg file (got %q...)", string(b[:min(8, len(b))]))
	}
	if !strings.Contains(string(b), "\x00") { // UTF-16 content present
		t.Error("rendered PReg looks empty")
	}

	// Empty passthrough + options still renders.
	merged2, err := mergeSecurityOptions(nil, o)
	if err != nil || len(merged2) == 0 {
		t.Fatalf("merge with nil passthrough: %v", err)
	}
}
