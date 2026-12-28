package openbao

import "testing"

// TestCheckScope is the S-01 gate: a template's scope must match the authenticated principal's account type.
func TestCheckScope(t *testing.T) {
	user := Identity{Name: "alice", Realm: "corp", IsMachine: false}
	machine := Identity{Name: "win-x", Realm: "corp", IsMachine: true}

	cases := []struct {
		name   string
		kind   string
		id     Identity
		haveID bool
		ok     bool
	}{
		{"user template, user principal", "user", user, true, true},
		{"user template, MACHINE principal (S-01 attack)", "user", machine, true, false},
		{"user template, unauthenticated", "user", Identity{}, false, false},
		// S-10 C: the logon template is the most sensitive (its cert opens a session), so it MUST enforce the
		// same S-01 binding as "user" — a machine requesting it would otherwise get a logon cert in a user's
		// name. logon is a user subtype: user principal only.
		{"logon template, user principal", "logon", user, true, true},
		{"logon template, MACHINE principal (S-01 attack on the logon template)", "logon", machine, true, false},
		{"logon template, unauthenticated", "logon", Identity{}, false, false},
		{"machine template, machine principal", "machine", machine, true, true},
		{"machine template, USER principal", "machine", user, true, false},
		{"machine template, unauthenticated", "machine", Identity{}, false, false},
		{"unknown scope imposes no binding (user)", "", user, true, true},
		{"unknown scope imposes no binding (machine)", "", machine, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkScope(tc.kind, tc.id, tc.haveID)
			if (err == nil) != tc.ok {
				t.Fatalf("checkScope(%q, machine=%v, haveID=%v) err=%v, want ok=%v", tc.kind, tc.id.IsMachine, tc.haveID, err, tc.ok)
			}
		})
	}
}
