package openbao

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Revoke marks a certificate revoked on the PKI mount, by serial number. OpenBao records the revocation and —
// when the mount has auto_rebuild enabled (see EnsureCRLConfig) — regenerates the CRL, so a Windows client
// checking the cRLDistributionPoint we bake into every issued cert (celProgram) sees the revocation without
// any further action. It returns the revocation time OpenBao recorded (RFC3339), for the CR status.
//
// The token must be allowed to write <mount>/revoke. This is NOT the sign-only runtime token the CES server
// holds; revocation runs as its own short-lived Job with a revoke-scoped token (the operator
// controller never talks to OpenBao itself). A nil client gets a default with a timeout.
//
// serial is the certificate serial number in OpenBao's canonical colon-hex form (e.g. "3f:2a:1c:..."). An
// already-revoked serial is treated as success (idempotent): revoking twice is not an error for us.
func Revoke(ctx context.Context, hc *http.Client, addr, token, mount, serial string) (revocationTime string, err error) {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	serial = strings.TrimSpace(serial)
	if serial == "" {
		return "", fmt.Errorf("openbao: revoke: empty serial number")
	}
	b, err := json.Marshal(map[string]any{"serial_number": serial})
	if err != nil {
		return "", err
	}
	url := strings.TrimRight(addr, "/") + "/v1/" + mount + "/revoke"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("openbao: revoke %s: %w", serial, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		msg := strings.TrimSpace(string(raw))
		// OpenBao/Vault returns 400 "certificate with serial ... already revoked" — idempotent for us.
		if resp.StatusCode == http.StatusBadRequest && strings.Contains(strings.ToLower(msg), "already revoked") {
			return "", nil
		}
		return "", fmt.Errorf("openbao: revoke %s: %d %s", serial, resp.StatusCode, msg)
	}
	var out struct {
		Data struct {
			RevocationTimeRFC3339 string `json:"revocation_time_rfc3339"`
		} `json:"data"`
	}
	_ = json.Unmarshal(raw, &out) // best-effort: the status field is informational
	return out.Data.RevocationTimeRFC3339, nil
}

// RotateCRL forces OpenBao to rebuild the full CRL now. With auto_rebuild enabled, OpenBao does NOT rebuild
// the CRL on each revoke (only periodically, within the grace period before expiry) — so a fresh revocation
// is invisible to clients for up to ~expiry unless delta CRLs are used. Calling this right after a revoke
// makes the revocation show up in the CRL the clients fetch (via the baked-in cRLDistributionPoint)
// immediately. The token needs `read` on <mount>/crl/rotate. A nil client gets a default with a timeout.
func RotateCRL(ctx context.Context, hc *http.Client, addr, token, mount string) error {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	url := strings.TrimRight(addr, "/") + "/v1/" + mount + "/crl/rotate"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("openbao: crl/rotate: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("openbao: crl/rotate: %d %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}
