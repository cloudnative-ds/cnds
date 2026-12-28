//go:build krbint

package krb

import (
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

// spnegoToken obtains a TGT then a service ticket for spn and returns the "Negotiate <b64>" header value.
func spnegoToken(t *testing.T, cfgPath, user, pass, realm, spn string) string {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("krb5 config: %v", err)
	}
	cl := client.NewWithPassword(user, realm, pass, cfg, client.DisablePAFXFAST(true))
	if err := cl.Login(); err != nil {
		t.Fatalf("login (TGT): %v", err)
	}
	t.Cleanup(cl.Destroy)
	s := spnego.SPNEGOClient(cl, spn)
	if err := s.AcquireCred(); err != nil {
		t.Fatalf("acquire service ticket for %s: %v", spn, err)
	}
	st, err := s.InitSecContext()
	if err != nil {
		t.Fatalf("init SPNEGO: %v", err)
	}
	tok, err := st.Marshal()
	if err != nil {
		t.Fatalf("marshal SPNEGO token: %v", err)
	}
	return "Negotiate " + base64.StdEncoding.EncodeToString(tok)
}

// TestSPNEGOAgainstDeployedCES drives a real client ticket at a DEPLOYED ces-server (its own keytab, in the
// pod) — the on-cluster Phase 2 proof. Gated by KRB_SERVER_URL (port-forwarded https endpoint). A non-401
// response means SPNEGO/Kerberos was accepted by the server's keytab.
func TestSPNEGOAgainstDeployedCES(t *testing.T) {
	url := os.Getenv("KRB_SERVER_URL")
	user, pass, realm, spn, confPath := os.Getenv("KRB_USER"), os.Getenv("KRB_PASS"), os.Getenv("KRB_REALM"), os.Getenv("KRB_SPN"), os.Getenv("KRB5_CONFIG")
	if url == "" || user == "" || pass == "" || realm == "" || spn == "" || confPath == "" {
		t.Skip("set KRB_SERVER_URL/KRB_USER/KRB_PASS/KRB_REALM/KRB_SPN/KRB5_CONFIG to run")
	}
	hdr := spnegoToken(t, confPath, user, pass, realm, spn)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", hdr)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("request to deployed CES: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized {
		t.Fatalf("deployed CES rejected the real ticket (401); SPNEGO/keytab mismatch")
	}
	t.Logf("deployed CES accepted the Kerberos ticket (status %d, not 401)", resp.StatusCode)
}

// TestSPNEGORoundTripIntegration proves gokrb5 (Protect) validates a REAL SPNEGO service ticket minted by a
// live Samba AD KDC against a keytab produced by `samba-tool domain exportkeytab`. Gated by env; run via the
// probe harness (port-forwarded KDC + exported keytab). It is the end-to-end proof of the Kerberos auth path.
//
//	KRB_KEYTAB  path to the exported HTTP/<fqdn> keytab
//	KRB5_CONFIG krb5.conf pointing at the (port-forwarded) KDC, TCP forced
//	KRB_USER / KRB_PASS / KRB_REALM  a client account to obtain the TGT
//	KRB_SPN     service principal, e.g. HTTP/ces.corp.cnds.test
func TestSPNEGORoundTripIntegration(t *testing.T) {
	ktPath, user, pass, realm, spn := os.Getenv("KRB_KEYTAB"), os.Getenv("KRB_USER"), os.Getenv("KRB_PASS"), os.Getenv("KRB_REALM"), os.Getenv("KRB_SPN")
	confPath := os.Getenv("KRB5_CONFIG")
	if ktPath == "" || user == "" || pass == "" || realm == "" || spn == "" || confPath == "" {
		t.Skip("set KRB_KEYTAB/KRB_USER/KRB_PASS/KRB_REALM/KRB_SPN/KRB5_CONFIG to run")
	}
	kt, err := LoadKeytab(ktPath)
	if err != nil {
		t.Fatalf("load keytab: %v", err)
	}
	// Server: the real Protect middleware with the service keytab. Reaching the handler means the SPNEGO
	// ticket validated against the keytab.
	reached := false
	srv := httptest.NewServer(Protect(kt)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})))
	defer srv.Close()

	// Client: obtain a TGT then a service ticket for the SPN, build the SPNEGO token.
	cfg, err := config.Load(confPath)
	if err != nil {
		t.Fatalf("krb5 config: %v", err)
	}
	cl := client.NewWithPassword(user, realm, pass, cfg, client.DisablePAFXFAST(true))
	if err := cl.Login(); err != nil {
		t.Fatalf("login (TGT): %v", err)
	}
	defer cl.Destroy()
	s := spnego.SPNEGOClient(cl, spn)
	if err := s.AcquireCred(); err != nil {
		t.Fatalf("acquire service ticket for %s: %v", spn, err)
	}
	st, err := s.InitSecContext()
	if err != nil {
		t.Fatalf("init SPNEGO: %v", err)
	}
	tok, err := st.Marshal()
	if err != nil {
		t.Fatalf("marshal SPNEGO token: %v", err)
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/CES/service.svc/CES", nil)
	req.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString(tok))
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || !reached {
		t.Fatalf("status = %d reached=%v, want 200 (keytab did not validate the real ticket)", resp.StatusCode, reached)
	}
	t.Logf("SPNEGO service ticket for %s validated by Protect against the exported keytab", spn)
}
