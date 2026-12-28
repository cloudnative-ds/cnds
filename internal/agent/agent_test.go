package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/cloudnative-ds/cnds/internal/samba"
)

type memFS map[string][]byte

func (m memFS) ReadFile(p string) ([]byte, error) {
	if b, ok := m[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}
func (m memFS) WriteFile(p string, b []byte, _ os.FileMode) error { m[p] = b; return nil }
func (m memFS) Exists(p string) bool {
	if _, ok := m[p]; ok {
		return true
	}
	for k := range m {
		if strings.HasPrefix(k, p+"/") {
			return true
		}
	}
	return false
}
func (m memFS) MkdirAll(string) error { return nil }
func (m memFS) RemoveAll(p string) error {
	for k := range m {
		if k == p || strings.HasPrefix(k, p+"/") {
			delete(m, k)
		}
	}
	return nil
}
func (m memFS) Rename(a, b string) error         { m[b] = m[a]; delete(m, a); return nil }
func (m memFS) ReadDir(string) ([]string, error) { return nil, nil }

type fakeRunner struct {
	calls            [][]string
	failOn           string
	created          memFS
	testjoinRejected bool // `net ads testjoin` returns INVALID_CREDENTIALS (orphaned account) vs "Join is OK"
}

func (f *fakeRunner) Run(_ context.Context, _ string, name string, args ...string) (string, string, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if f.failOn != "" && name == f.failOn {
		return "", "ERROR: something with S3cret-Pw inside", errors.New("exit status 1")
	}
	if name == "net" && strings.Contains(strings.Join(args, " "), "testjoin") {
		if f.testjoinRejected {
			return "", "Join to domain is not valid: LDAP_INVALID_CREDENTIALS", errors.New("exit status 255")
		}
		return "Join is OK\n", "", nil
	}
	switch {
	case name == "samba-tool":
		f.created[samba.StateDir+"/private/sam.ldb"] = []byte("db")
	case name == "ldbsearch" && strings.Contains(strings.Join(args, " "), "defaultNamingContext"):
		return "dn: \ndefaultNamingContext: DC=corp,DC=example,DC=org\n", "", nil
	case name == "ldbsearch":
		return "dn: DC=corp,DC=example,DC=org\nobjectSid: S-1-5-21-1-2-3\n", "", nil
	}
	return "", "", nil
}

func bootstrapFS() memFS {
	b, _ := json.Marshal(Bootstrap{Realm: "CORP.EXAMPLE.ORG", Workgroup: "CORP", HostName: "dc-0", HostIP: "192.168.0.210",
		Options: []string{"acl_xattr:security_acl_name = user.NTACL"}})
	return memFS{BootstrapFile: b, PasswordFile: []byte("S3cret-Pw\n")}
}

func TestDecide(t *testing.T) {
	cases := []struct {
		name                          string
		marker, files, partial, order bool
		want                          Decision
	}{
		{"marker wins even with an order", true, true, false, true, StartExisting},
		{"marker without order", true, true, false, false, StartExisting},
		{"empty volume with order", false, false, false, true, Provision},
		{"empty volume without order never provisions", false, false, false, false, WaitForever},
		{"foreign data is never touched", false, true, false, true, Refuse},
		{"foreign data without order", false, true, false, false, Refuse},
		{"own partial attempt with order is retried", false, true, true, true, WipeAndProvision},
		{"own partial attempt without order waits", false, true, true, false, Refuse},
	}
	for _, c := range cases {
		if got := Decide(c.marker, c.files, c.partial, c.order); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestProvisionWritesMarkerAndKeepsPasswordOutOfStatus(t *testing.T) {
	fs := bootstrapFS()
	r := &fakeRunner{created: fs}
	a := &Agent{Runner: r, FS: fs}
	ok, err := a.Prepare(context.Background(), true)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if string(fs[MarkerFile]) != "S-1-5-21-1-2-3" || fs.Exists(inProgressFile) {
		t.Fatalf("marker=%q partial=%v", fs[MarkerFile], fs.Exists(inProgressFile))
	}
	st := a.Status()
	if !st.Provisioned || st.DomainSID != "S-1-5-21-1-2-3" || st.ProvisionedBy != "this-pod" {
		t.Fatalf("status %+v", st)
	}
	b, _ := json.Marshal(st)
	if strings.Contains(string(b), "S3cret-Pw") {
		t.Fatal("password leaked into status")
	}
	prov := strings.Join(r.calls[0], " ")
	if !strings.Contains(prov, "--host-ip=192.168.0.210") || !strings.Contains(prov, "--option=acl_xattr:security_acl_name = user.NTACL") {
		t.Fatalf("provision args: %s", prov)
	}
}

func TestSecondStartNeverProvisions(t *testing.T) {
	fs := bootstrapFS()
	fs[MarkerFile] = []byte("S-1-5-21-9-9-9")
	fs[samba.StateDir+"/private/sam.ldb"] = []byte("db")
	r := &fakeRunner{created: fs}
	a := &Agent{Runner: r, FS: fs}
	ok, err := a.Prepare(context.Background(), true) // the bootstrap order is still on the pod
	if err != nil || !ok || len(r.calls) != 0 {
		t.Fatalf("ok=%v err=%v calls=%v", ok, err, r.calls)
	}
	if a.Status().DomainSID != "S-1-5-21-9-9-9" || a.Status().ProvisionedBy != "" {
		t.Fatalf("status %+v", a.Status())
	}
}

func TestStaleJoinVolumeRejoinsInsteadOfStartingZombie(t *testing.T) {
	// Marker + database present (so Decide picks StartExisting) BUT the pod carries a "join" order: the operator
	// only orders a secondary DC to join when the domain no longer knows it (scaled down then back up onto a
	// Retained PVC). Starting the stale DB would be a silent INVALID_CREDENTIALS zombie — the agent must wipe and
	// re-join instead. A plain StartExisting restart makes zero runner calls (TestSecondStartNeverProvisions), so
	// any runner activity here proves the re-join path ran.
	t.Setenv(BootstrapEnv, "join")
	fs := bootstrapFS()
	fs[MarkerFile] = []byte("S-1-5-21-9-9-9")
	fs[samba.StateDir+"/private/sam.ldb"] = []byte("stale-db")
	fs[samba.StateDir+"/etc/smb.conf"] = []byte("[global]\n realm = CORP.EXAMPLE.ORG\n")
	r := &fakeRunner{created: fs, testjoinRejected: true} // directory rejects the stale account
	a := &Agent{Runner: r, FS: fs}
	// join() shells out to a real kinit, which is absent in unit tests, so Prepare may error there — that is fine.
	// What matters is that the orphan branch WIPED the stale volume on the way to re-joining, rather than taking
	// the StartExisting path (which keeps the marker and the database and makes no changes).
	_, _ = a.Prepare(context.Background(), true)
	if fs.Exists(MarkerFile) {
		t.Fatal("stale marker must be removed (re-join path), not kept (StartExisting)")
	}
	if fs.Exists(samba.StateDir + "/private/sam.ldb") {
		t.Fatal("stale database must be wiped before re-join")
	}
}

// A whole-domain hibernation resume clears the operator's provisioned bookkeeping, so a secondary DC gets
// order=join even though its account is intact. The agent must NOT wipe it: `net ads testjoin` succeeds, so it
// takes the normal StartExisting path (keeps marker + database, no re-join).
func TestHibernationResumeDoesNotRejoin(t *testing.T) {
	t.Setenv(BootstrapEnv, "join")
	fs := bootstrapFS()
	fs[MarkerFile] = []byte("S-1-5-21-9-9-9")
	fs[samba.StateDir+"/private/sam.ldb"] = []byte("good-db")
	fs[samba.StateDir+"/etc/smb.conf"] = []byte("[global]\n realm = CORP.EXAMPLE.ORG\n")
	r := &fakeRunner{created: fs, testjoinRejected: false} // account intact: "Join is OK"
	a := &Agent{Runner: r, FS: fs}
	ok, err := a.Prepare(context.Background(), true)
	if err != nil || !ok {
		t.Fatalf("resume must StartExisting cleanly: ok=%v err=%v", ok, err)
	}
	if !fs.Exists(MarkerFile) || !fs.Exists(samba.StateDir+"/private/sam.ldb") {
		t.Fatal("intact volume must be kept (StartExisting), not wiped")
	}
	if a.Status().DomainSID != "S-1-5-21-9-9-9" {
		t.Fatalf("StartExisting must adopt the existing SID; status=%+v", a.Status())
	}
	for _, c := range r.calls {
		if j := strings.Join(c, " "); strings.Contains(j, "domain") && strings.Contains(j, "join") {
			t.Fatalf("resume must not re-join; calls=%v", r.calls)
		}
	}
}

func TestEmptyVolumeWithoutOrderWaits(t *testing.T) {
	fs := bootstrapFS()
	r := &fakeRunner{created: fs}
	a := &Agent{Runner: r, FS: fs}
	ok, err := a.Prepare(context.Background(), false)
	if ok || err != nil || len(r.calls) != 0 || a.Status().Phase != PhaseWaitingForBootstrap {
		t.Fatalf("ok=%v err=%v calls=%v status=%+v", ok, err, r.calls, a.Status())
	}
}

func TestMissingPasswordIsReported(t *testing.T) {
	fs := bootstrapFS()
	delete(fs, PasswordFile)
	r := &fakeRunner{created: fs}
	a := &Agent{Runner: r, FS: fs}
	if ok, _ := a.Prepare(context.Background(), true); ok || len(r.calls) != 0 {
		t.Fatal("must not provision without password")
	}
	if a.Status().Reason != "AdminSecretMissing" || fs.Exists(inProgressFile) {
		t.Fatalf("status %+v", a.Status())
	}
}

func TestFailedProvisioningIsRedactedThenRetried(t *testing.T) {
	fs := bootstrapFS()
	r := &fakeRunner{created: fs, failOn: "samba-tool"}
	a := &Agent{Runner: r, FS: fs}
	_, err := a.Prepare(context.Background(), true)
	if err == nil || strings.Contains(err.Error(), "S3cret-Pw") || strings.Contains(a.Status().Error, "S3cret-Pw") {
		t.Fatalf("error must be redacted: %v / %q", err, a.Status().Error)
	}
	if !fs.Exists(inProgressFile) {
		t.Fatal("own attempt must be marked")
	}
	fs[samba.StateDir+"/private/sam.ldb"] = []byte("partial")
	r.failOn = ""
	ok, err := a.Prepare(context.Background(), true)
	if err != nil || !ok || string(fs[MarkerFile]) != "S-1-5-21-1-2-3" {
		t.Fatalf("retry: ok=%v err=%v", ok, err)
	}
}

func TestStatusHandler(t *testing.T) {
	a := &Agent{FS: memFS{}, Version: "v1"}
	a.update(func(s *Status) { s.Phase = PhaseRunning; s.DomainSID = "S-1-5-21-1-2-3" })
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest("GET", StatusPath, nil))
	var st Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || st.Phase != PhaseRunning || st.AgentVersion != "v1" {
		t.Fatalf("status %s: %v", rec.Body.String(), err)
	}
	rec = httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest("POST", StatusPath, nil))
	if rec.Code != 405 {
		t.Fatalf("the status API is read-only, POST gave %d", rec.Code)
	}
}
