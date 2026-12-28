package main

import "testing"

// TestTicketNamesUser is the S-07 gate: a decrypted service ticket must name the very user being validated,
// not merely decrypt with our keytab (a replayed ticket from another account decrypts too).
func TestTicketNamesUser(t *testing.T) {
	cases := []struct {
		name   string
		cname  []string
		crealm string
		sam    string
		realm  string
		want   bool
	}{
		{"exact match", []string{"alice"}, "CORP.CNDS.TEST", "alice", "CORP.CNDS.TEST", true},
		{"case-insensitive", []string{"Alice"}, "corp.cnds.test", "alice", "CORP.CNDS.TEST", true},
		{"wrong user (replayed ticket, S-07 attack)", []string{"attacker"}, "CORP.CNDS.TEST", "alice", "CORP.CNDS.TEST", false},
		{"wrong realm", []string{"alice"}, "OTHER.REALM", "alice", "CORP.CNDS.TEST", false},
		{"empty cname", nil, "CORP.CNDS.TEST", "alice", "CORP.CNDS.TEST", false},
		{"multi-part cname does not equal sam", []string{"alice", "x"}, "CORP.CNDS.TEST", "alice", "CORP.CNDS.TEST", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ticketNamesUser(tc.cname, tc.crealm, tc.sam, tc.realm); got != tc.want {
				t.Fatalf("ticketNamesUser(%v,%q,%q,%q)=%v want %v", tc.cname, tc.crealm, tc.sam, tc.realm, got, tc.want)
			}
		})
	}
}
