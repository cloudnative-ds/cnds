package krb

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jcmturner/gokrb5/v8/keytab"
)

// Without an Authorization: Negotiate header the middleware must challenge with 401 + WWW-Authenticate:
// Negotiate (the SPNEGO handshake Windows expects), and must not reach the protected handler.
func TestProtectChallengesWithoutNegotiate(t *testing.T) {
	reached := false
	h := Protect(keytab.New())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/CES/service.svc/CES", nil))

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
	if got := rr.Header().Get("WWW-Authenticate"); got != "Negotiate" {
		t.Fatalf("WWW-Authenticate = %q, want Negotiate", got)
	}
	if reached {
		t.Fatal("protected handler reached on an unauthenticated request")
	}
}

// A malformed Negotiate token must be rejected (401), never passed through.
func TestProtectRejectsGarbageToken(t *testing.T) {
	h := Protect(keytab.New())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("protected handler reached with a bogus token")
	}))
	req := httptest.NewRequest(http.MethodGet, "/CES/service.svc/CES", nil)
	req.Header.Set("Authorization", "Negotiate bm90LWEtdG9rZW4=")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 for a bogus token", rr.Code)
	}
}

// TestAccountFromSAM covers the S-01 machine-vs-user detection: the type is read before the '$' is stripped.
func TestAccountFromSAM(t *testing.T) {
	cases := []struct {
		raw     string
		name    string
		machine bool
	}{
		{"WIN-X$", "WIN-X", true},
		{"alice", "alice", false},
		{"svc-kc", "svc-kc", false},
		{"$", "", true}, // degenerate: still flagged machine, empty host (caller skips naming)
	}
	for _, c := range cases {
		name, machine := accountFromSAM(c.raw)
		if name != c.name || machine != c.machine {
			t.Errorf("accountFromSAM(%q) = (%q,%v), want (%q,%v)", c.raw, name, machine, c.name, c.machine)
		}
	}
}
