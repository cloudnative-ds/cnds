package openbao

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestEnsureCRLConfig checks the provisioning init enables CRL auto-rebuild and advertises the client-reachable
// CRL URL on the mount — the two settings without which Windows treats issued certs as revocation-unknown.
func TestEnsureCRLConfig(t *testing.T) {
	got := map[string]map[string]any{}
	bao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		// key by the mount-relative path, e.g. "config/crl"
		p := r.URL.Path
		if i := strings.Index(p, "/pki/"); i >= 0 {
			p = p[i+len("/pki/"):]
		}
		got[p] = body
		w.WriteHeader(http.StatusNoContent)
	}))
	defer bao.Close()

	const url = "http://pki.example:8200/v1/pki/crl"
	if err := EnsureCRLConfig(context.Background(), bao.Client(), bao.URL, "tok", "pki", url); err != nil {
		t.Fatal(err)
	}

	crl, ok := got["config/crl"]
	if !ok {
		t.Fatal("config/crl was never written")
	}
	if crl["auto_rebuild"] != true {
		t.Errorf("config/crl auto_rebuild = %v, want true", crl["auto_rebuild"])
	}
	urls, ok := got["config/urls"]
	if !ok {
		t.Fatal("config/urls was never written")
	}
	cdps, _ := urls["crl_distribution_points"].([]any)
	if len(cdps) != 1 || cdps[0] != url {
		t.Errorf("crl_distribution_points = %v, want [%q]", urls["crl_distribution_points"], url)
	}
}
