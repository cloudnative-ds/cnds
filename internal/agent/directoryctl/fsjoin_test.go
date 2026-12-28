package directoryctl

import (
	"strings"
	"testing"
)

// TestFSMarkerConsistency locks the orphan-cleanup recognition (S-08): the marker stamped on a
// neutralized account (fsMarker, with the CR UID) must be matched by the cleanup prefix (fsMarkerScope), and
// the trailing slash must stop one file server's name from prefix-matching another's ("app" vs "app2").
func TestFSMarkerConsistency(t *testing.T) {
	const ns, name, uid = "ns1", "app", "874caf77-9f7c-4fd4-84c9-070203df10dd"
	if !strings.HasPrefix(fsMarker(ns, name, uid), fsMarkerScope(ns, name)) {
		t.Fatalf("own marker %q not matched by its own scope %q", fsMarker(ns, name, uid), fsMarkerScope(ns, name))
	}
	// A different file server in the same namespace must not be recognized as ours.
	if strings.HasPrefix(fsMarker(ns, "app2", uid), fsMarkerScope(ns, name)) {
		t.Error("marker for app2 wrongly matched scope of app (missing trailing-slash boundary)")
	}
	if strings.HasPrefix(fsMarker("ns12", name, uid), fsMarkerScope("ns1", name)) {
		t.Error("marker in ns12 wrongly matched scope of ns1")
	}
}

// TestSddlOwnerSkipsHeader locks R-05: `dsacl get` prints a "descriptor for <dn>:" header before the SDDL,
// so sddlOwner must find the O: line, not assume the whole output starts with O: (it never did, so the
// owner signal was dead).
func TestSddlOwnerSkipsHeader(t *testing.T) {
	out := "descriptor for CN=FILES,OU=machines,DC=corp:\nO:S-1-5-21-1-2-3-1108G:DAD:AI(A;;FA;;;DA)S:AI"
	if got := sddlOwner(out); got != "S-1-5-21-1-2-3-1108" {
		t.Errorf("owner = %q, want S-1-5-21-1-2-3-1108 (header line must be skipped)", got)
	}
	if got := sddlOwner("descriptor for X:\nno descriptor returned"); got != "" {
		t.Errorf("no O: line must yield empty, got %q", got)
	}
}

// TestDirectACEsFor guards the neutralization of a file server's machine account (S-08 phase 2b): only the
// join account's DIRECTLY-assigned ACEs are stripped — inherited ones and other trustees are left alone.
func TestDirectACEsFor(t *testing.T) {
	joiner := "S-1-5-21-1-2-3-1108"
	other := "S-1-5-21-1-2-3-512"
	sd := "O:" + joiner + "G:DUD:AI" +
		"(A;;LCRPDTLOCRSDRC;;;" + joiner + ")" + // direct joiner (delete/control-access/...) -> strip
		"(OA;;WP;bf967950-0de6-11d0-a285-00aa003049e2;bf967a86-0de6-11d0-a285-00aa003049e2;" + joiner + ")" + // direct joiner WP -> strip
		"(OA;ID;SW;9b026da6-0d3c-465c-8bee-5199d7165cba;;" + joiner + ")" + // inherited (ID) -> keep
		"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;" + other + ")" + // another trustee -> keep
		"(OA;;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;;PS)" + // SELF -> keep
		"(A;CIID;LC;;;RU)"

	got := directACEsFor(sd, joiner)
	if len(got) != 2 {
		t.Fatalf("expected 2 direct joiner ACEs, got %d: %v", len(got), got)
	}
	for _, a := range got {
		fields := strings.Split(a[1:len(a)-1], ";")
		if fields[5] != joiner {
			t.Errorf("ACE %q trustee is not the joiner", a)
		}
		if strings.Contains(fields[1], "ID") {
			t.Errorf("ACE %q is inherited and must not be selected", a)
		}
	}
	// None of the kept ACEs (inherited joiner, other trustee, SELF) must be selected.
	all := strings.Join(got, "")
	if strings.Contains(all, "PS)") || strings.Contains(all, other) || strings.Contains(all, ";ID;") {
		t.Errorf("selected an ACE that should have been kept: %v", got)
	}
}
