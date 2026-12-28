package directoryctl

import (
	"context"
	"errors"
	"reflect"
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
	"github.com/cloudnative-ds/cnds/internal/gpo"
)

// setExtensionNames must MERGE the Registry CSE, preserving other CSEs (Drive Maps…) on an adopted GPO
// (agent follow-up #3). Groups come back sorted by CSE GUID.
func TestMergeRegistryCSE(t *testing.T) {
	reg := gpo.RegistryExtensionNames // "[{35378EAC-...}{D02B1F72-...}]"
	dm := "[{5794DAFD-BE60-433F-88A2-1A31939AC01F}{3BAE7E51-E3F4-41D0-853D-9BB9FD47605F}]"
	if got := mergeRegistryCSE("", true); got != reg {
		t.Errorf("add to empty = %q, want %q", got, reg)
	}
	if got := mergeRegistryCSE(dm, true); got != reg+dm { // 35378EAC sorts before 5794DAFD
		t.Errorf("add keeping drive maps = %q, want %q", got, reg+dm)
	}
	if got := mergeRegistryCSE(reg+dm, false); got != dm { // registry removed, drive maps kept
		t.Errorf("remove registry keeping drive maps = %q, want %q", got, dm)
	}
	if got := mergeRegistryCSE(reg, false); got != "" {
		t.Errorf("remove the only CSE = %q, want empty", got)
	}
}

// gpo-ou-findings #4: flag registry keys written outside the managed Policy hives (they tattoo — survive the
// GPO's removal); managed-hive keys (removed on unlink) are not flagged. Case-insensitive, deduped, sorted.
func TestTattooingKeys(t *testing.T) {
	raw := []byte(`[
		{"keyname":"Software\\Policies\\Acme\\A","valuename":"V","class":"MACHINE","type":"REG_DWORD","data":1},
		{"keyname":"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","valuename":"W","class":"MACHINE","type":"REG_DWORD","data":1},
		{"keyname":"System\\CurrentControlSet\\Control\\Lsa","valuename":"LmCompatibilityLevel","class":"MACHINE","type":"REG_DWORD","data":5},
		{"keyname":"System\\CurrentControlSet\\Control\\Lsa","valuename":"NoLMHash","class":"MACHINE","type":"REG_DWORD","data":1},
		{"keyname":"SYSTEM\\CurrentControlSet\\Control\\Lsa","valuename":"RestrictSendingNTLMTraffic","class":"MACHINE","type":"REG_DWORD","data":2},
		{"keyname":"Software\\Acme\\Pref","valuename":"P","class":"MACHINE","type":"REG_DWORD","data":1}
	]`)
	got, err := tattooingKeys(raw)
	if err != nil {
		t.Fatal(err)
	}
	// The Lsa key appears three times across two casings (System\ and SYSTEM\); registry keys are
	// case-insensitive, so it must report exactly once, keeping the first casing seen.
	want := []string{`Software\Acme\Pref`, `System\CurrentControlSet\Control\Lsa`}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("tattooingKeys =\n  %v\nwant\n  %v", got, want)
	}
	// Empty / whitespace-only content has no keys and never errors.
	for _, empty := range [][]byte{nil, []byte("   ")} {
		if k, err := tattooingKeys(empty); err != nil || k != nil {
			t.Errorf("tattooingKeys(%q) = %v, %v; want nil, nil", empty, k, err)
		}
	}
}

// gpo-ou-findings #5: the per-class version counters must track per-class CONTENT. Hashing each class's
// rendered Registry.pol separately means a computer-only edit leaves the user hash (and so the user version
// counter) untouched; an absent class hashes to "".
func TestClassHashes(t *testing.T) {
	both := []byte(`[
		{"keyname":"Software\\Policies\\M","valuename":"V","class":"MACHINE","type":"REG_DWORD","data":1},
		{"keyname":"Software\\Policies\\U","valuename":"V","class":"USER","type":"REG_DWORD","data":1}
	]`)
	m1, u1, err := classHashes(both, nil, nil)
	if err != nil || m1 == "" || u1 == "" {
		t.Fatalf("both classes present: m=%q u=%q err=%v", m1, u1, err)
	}

	// Change ONLY the machine value → machine hash changes, user hash stays identical.
	machineChanged := []byte(`[
		{"keyname":"Software\\Policies\\M","valuename":"V","class":"MACHINE","type":"REG_DWORD","data":2},
		{"keyname":"Software\\Policies\\U","valuename":"V","class":"USER","type":"REG_DWORD","data":1}
	]`)
	m2, u2, _ := classHashes(machineChanged, nil, nil)
	if m2 == m1 {
		t.Error("machine hash should change when a machine value changes")
	}
	if u2 != u1 {
		t.Errorf("user hash must NOT change on a machine-only edit: %q != %q", u2, u1)
	}

	// Machine-only content → user hash is empty (absent class never bumps the user counter).
	mOnly, uOnly, _ := classHashes([]byte(`[{"keyname":"Software\\Policies\\M","valuename":"V","class":"MACHINE","type":"REG_DWORD","data":1}]`), nil, nil)
	if mOnly == "" || uOnly != "" {
		t.Errorf("machine-only: want machine set + user empty, got m=%q u=%q", mOnly, uOnly)
	}

	// Empty content → both empty, no error.
	if m, u, err := classHashes(nil, nil, nil); err != nil || m != "" || u != "" {
		t.Errorf("empty: want \"\",\"\",nil; got %q,%q,%v", m, u, err)
	}
}

// Adoption: an existing GPC is taken over in place, continuing its versionNumber; a missing one is a
// retryable not-ready error (so a typo'd adoptGUID is visible rather than silently creating nothing).
func TestAdoptGPC(t *testing.T) {
	r := &GPOReconciler{Env: &Env{BaseDN: tBaseDN, LDB: &directory.LDB{Runner: nil, URL: "x"}}}

	r.LDB.Runner = &dispatchRunner{searchOut: "dn: CN={GUID},CN=Policies,CN=System," + tBaseDN + "\nversionNumber: 65537\n"}
	if v, err := r.adoptGPC(context.Background(), "{GUID}"); err != nil || v != 65537 {
		t.Fatalf("adopt existing GPC: got v=%d err=%v; want 65537, nil", v, err)
	}

	r.LDB.Runner = &dispatchRunner{searchOut: ""} // no entry
	if _, err := r.adoptGPC(context.Background(), "{MISSING}"); err == nil {
		t.Fatal("adopting a non-existent GPC must error, not silently succeed")
	}
}

// Conservative adoption (gpo-ou-findings): a GPO adopted via spec.adoptGUID must not be clobbered — its
// content, links and name are preserved until the CR declares each. nil (omitted) preserves; a set value (or
// an explicit empty links list) is enforced. A non-adopted GPO preserves nothing.
func TestAdoptionPreserves(t *testing.T) {
	gp := func(adopt, display string, reg *sambav1.RegistrySource, links []sambav1.GPOLink) *sambav1.SambaGroupPolicy {
		return &sambav1.SambaGroupPolicy{Spec: sambav1.SambaGroupPolicySpec{AdoptGUID: adopt, DisplayName: display, Registry: reg, Links: links}}
	}
	reg := &sambav1.RegistrySource{}
	for _, tc := range []struct {
		name                    string
		p                       *sambav1.SambaGroupPolicy
		wContent, wLinks, wName bool
	}{
		{"not adopted preserves nothing", gp("", "", nil, nil), false, false, false},
		{"adopted, all omitted → preserve all", gp("{G}", "", nil, nil), true, true, true},
		{"adopted, registry declared → take content", gp("{G}", "", reg, nil), false, true, true},
		{"adopted, displayName declared → take name", gp("{G}", "X", nil, nil), true, true, false},
		{"adopted, links:[] (explicit none) → enforce links", gp("{G}", "", nil, []sambav1.GPOLink{}), true, false, true},
		{"adopted, links set → enforce links", gp("{G}", "", nil, []sambav1.GPOLink{{DomainRoot: true}}), true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, l, n := adoptionPreserves(tc.p)
			if c != tc.wContent || l != tc.wLinks || n != tc.wName {
				t.Errorf("got content=%v links=%v name=%v; want %v %v %v", c, l, n, tc.wContent, tc.wLinks, tc.wName)
			}
		})
	}
}

// otherCSEs flags the non-Registry client-side extensions an unmanaged GPO carries (adoption won't reproduce
// them) from gPC{Machine,User}ExtensionNames, excluding the Registry CSE, deduped and sorted.
func TestOtherCSEs(t *testing.T) {
	reg := "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
	prefs := "[{00000000-0000-0000-0000-000000000001}{11111111-0000-0000-0000-000000000000}]"
	sec := "[{00000000-0000-0000-0000-000000000002}{22222222-0000-0000-0000-000000000000}]"

	if got := otherCSEs(reg); got != nil {
		t.Errorf("registry-only GPO must flag no other CSE, got %v", got)
	}
	if got := otherCSEs(""); got != nil {
		t.Errorf("empty must be nil, got %v", got)
	}
	null := "[{00000000-0000-0000-0000-000000000000}{33333333-0000-0000-0000-000000000000}]"
	got := otherCSEs(reg + null + sec + prefs) // registry + null placeholder excluded, the other two kept, sorted
	want := []string{"{00000000-0000-0000-0000-000000000001}", "{00000000-0000-0000-0000-000000000002}"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("otherCSEs = %v, want %v", got, want)
	}
}

func gpc(guid, display string) directory.Entry {
	a := map[string][]string{"cn": {guid}}
	if display != "" {
		a["displayname"] = []string{display}
	}
	return directory.Entry{DN: "CN=" + guid + ",CN=Policies,CN=System,DC=corp", Attrs: a}
}

// Drift detection (gpo-ou-findings #3): report GPOs owned by neither a SambaGroupPolicy nor the two built-in
// defaults, sorted, as "displayName {GUID}"; fall back to the GUID when a GPO has no displayName.
func TestFilterUnmanagedGPOs(t *testing.T) {
	managedGUID := "{AAAAAAAA-0000-0000-0000-000000000001}"
	entries := []directory.Entry{
		gpc("{31B2F340-016D-11D2-945F-00C04FB984F9}", "Default Domain Policy"),             // built-in: excluded
		gpc("{6AC1786C-016F-11D2-945F-00C04FB984F9}", "Default Domain Controllers Policy"), // built-in: excluded
		gpc(managedGUID, "enroll-autoenroll"),                                              // managed: excluded
		gpc("{BBBBBBBB-0000-0000-0000-000000000002}", "TEST machine domain"),               // foreign: reported
		gpc("{CCCCCCCC-0000-0000-0000-000000000003}", ""),                                  // foreign, no name: GUID
	}
	managed := map[string]bool{managedGUID: true}
	got := filterUnmanagedGPOs(entries, managed)
	want := []string{
		"TEST machine domain {BBBBBBBB-0000-0000-0000-000000000002}",
		"{CCCCCCCC-0000-0000-0000-000000000003} {CCCCCCCC-0000-0000-0000-000000000003}",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("filterUnmanagedGPOs =\n  %v\nwant\n  %v", got, want)
	}
}

// cannedRunner returns fixed output/err for every Run call, recording the last argv.
type cannedRunner struct {
	stdout, stderr string
	err            error
	lastArgs       []string
}

func (c *cannedRunner) Run(_ context.Context, _ string, name string, args ...string) (string, string, error) {
	c.lastArgs = append([]string{name}, args...)
	return c.stdout, c.stderr, c.err
}

// A GPO finalizer unlinks the policy from each container it was linked to. When an OU is deleted in the same
// pass as a GPO linked to it, the container DN no longer resolves and samba-tool errors — the dellink must be
// treated as already-done, or the finalizer loops forever (gpo-ou-findings #1). setlink(add=true) has no such
// leniency: a missing container is a real failure when we are trying to create a link.
func TestSetlinkDellinkIdempotent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		add     bool
		stderr  string
		wantErr bool
	}{
		{"dellink: OU already gone (No such Base DN)", false, "ERROR: uncaught exception - No such Base DN", false},
		{"dellink: object gone (No such object)", false, "ERROR(ldb): No such object", false},
		{"dellink: link already absent (No GPO)", false, "No GPO foo linked to container", false},
		{"dellink: genuine failure still errors", false, "ERROR: database is locked", true},
		{"setlink: missing container is a real error", true, "ERROR: No such Base DN", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fr := &cannedRunner{stderr: tc.stderr, err: errors.New("exit status 1")}
			r := &GPOReconciler{Env: &Env{LDB: &directory.LDB{Runner: fr, URL: "sam.ldb"}}}
			err := r.setlink(context.Background(), "OU=gone,DC=corp", "{GUID}", tc.add)
			if tc.wantErr && err == nil {
				t.Fatalf("expected an error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected idempotent success, got %v", err)
			}
			wantCmd := "dellink"
			if tc.add {
				wantCmd = "setlink"
			}
			if len(fr.lastArgs) < 3 || fr.lastArgs[2] != wantCmd {
				t.Fatalf("expected samba-tool gpo %s, got argv %v", wantCmd, fr.lastArgs)
			}
		})
	}
}
