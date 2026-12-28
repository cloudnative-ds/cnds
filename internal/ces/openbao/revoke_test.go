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

// TestRevoke checks the revoke call hits <mount>/revoke with the serial and token, and returns the revocation
// time OpenBao reports.
func TestRevoke(t *testing.T) {
	var gotPath, gotToken string
	var gotBody map[string]any
	bao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Vault-Token")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"revocation_time_rfc3339":"2026-11-29T10:00:00Z"}}`))
	}))
	defer bao.Close()

	rt, err := Revoke(context.Background(), bao.Client(), bao.URL, "tok", "pki", "3f:2a:1c")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(gotPath, "/v1/pki/revoke") {
		t.Errorf("path = %q, want .../v1/pki/revoke", gotPath)
	}
	if gotToken != "tok" {
		t.Errorf("token header = %q, want tok", gotToken)
	}
	if gotBody["serial_number"] != "3f:2a:1c" {
		t.Errorf("serial_number = %v, want 3f:2a:1c", gotBody["serial_number"])
	}
	if rt != "2026-11-29T10:00:00Z" {
		t.Errorf("revocationTime = %q, want 2026-11-29T10:00:00Z", rt)
	}
}

// TestRevokeAlreadyRevoked treats OpenBao's "already revoked" 400 as success (idempotent): re-revoking a serial
// must not fail the SambaCertRevocation.
func TestRevokeAlreadyRevoked(t *testing.T) {
	bao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"errors":["certificate with serial 3f:2a:1c already revoked"]}`))
	}))
	defer bao.Close()

	if _, err := Revoke(context.Background(), bao.Client(), bao.URL, "tok", "pki", "3f:2a:1c"); err != nil {
		t.Fatalf("already-revoked should be idempotent, got error: %v", err)
	}
}

// TestRevokeEmptySerial rejects an empty serial before any request.
func TestRevokeEmptySerial(t *testing.T) {
	if _, err := Revoke(context.Background(), http.DefaultClient, "http://unused", "tok", "pki", "  "); err == nil {
		t.Fatal("empty serial should error")
	}
}
