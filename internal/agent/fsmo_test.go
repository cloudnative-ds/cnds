package agent

import (
	"context"
	"reflect"
	"slices"
	"testing"
)

// fsmoRunner returns a fixed `fsmo show` output for the fsmo-show call and nothing else.
type fsmoRunner struct{ out string }

func (f fsmoRunner) Run(_ context.Context, _ string, name string, args ...string) (string, string, error) {
	if name == "samba-tool" && len(args) > 0 && args[0] == "fsmo" {
		return f.out, "", nil
	}
	return "", "", nil
}

func TestOwnedFSMORoles(t *testing.T) {
	// dc-0 owns the five classic roles; dc-1 owns the two DNS roles. The server CN is the upper-case host.
	show := "SchemaMasterRole owner: CN=NTDS Settings,CN=DC-0,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=example,DC=org\n" +
		"InfrastructureMasterRole owner: CN=NTDS Settings,CN=DC-0,CN=Servers,CN=Sites,CN=Configuration,DC=corp\n" +
		"RidAllocationMasterRole owner: CN=NTDS Settings,CN=DC-0,CN=Servers,CN=Sites\n" +
		"PdcEmulationMasterRole owner: CN=NTDS Settings,CN=DC-0,CN=Servers\n" +
		"DomainNamingMasterRole owner: CN=NTDS Settings,CN=DC-0,CN=Servers\n" +
		"DomainDnsZonesMasterRole owner: CN=NTDS Settings,CN=DC-1,CN=Servers\n" +
		"ForestDnsZonesMasterRole owner: CN=NTDS Settings,CN=DC-1,CN=Servers\n"
	a := &Agent{Runner: fsmoRunner{out: show}}

	got, err := a.ownedFSMORoles(context.Background(), "dc-0")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{"infrastructure", "naming", "pdc", "rid", "schema"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dc-0 owns %v, want %v", got, want)
	}

	got, _ = a.ownedFSMORoles(context.Background(), "DC-1") // case-insensitive match
	slices.Sort(got)
	if want := []string{"domaindns", "forestdns"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("dc-1 owns %v, want %v", got, want)
	}

	if got, _ := a.ownedFSMORoles(context.Background(), "dc-2"); len(got) != 0 {
		t.Fatalf("dc-2 owns nothing, got %v", got)
	}
}

func TestFSMORoleValid(t *testing.T) {
	for _, r := range []string{"schema", "naming", "pdc", "rid", "infrastructure", "domaindns", "forestdns"} {
		if !FSMORoleValid(r) {
			t.Errorf("%q should be valid", r)
		}
	}
	for _, r := range []string{"", "PDC", "owner", "dns"} {
		if FSMORoleValid(r) {
			t.Errorf("%q should be invalid", r)
		}
	}
}
