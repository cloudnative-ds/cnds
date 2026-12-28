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

// EnsureCRLConfig makes the PKI mount's CRL usable by Windows clients. It enables CRL auto-rebuild — without
// it the CRL expires at `expiry` (72h) and is never regenerated, after which Windows treats every issued
// cert as revocation-unknown (CERT_TRUST_IS_OFFLINE_REVOCATION / CRYPT_E_NO_REVOCATION_CHECK) and, for
// smartcard logon, refuses to offer the card. It also advertises the client-reachable CRL URL on the mount
// (config/urls); the per-cert CRL distribution point is set separately in the CEL role (celProgram) from the
// same URL. The token must be allowed to write <mount>/config/*; it is the provisioning token, run once from
// the ensure-cel-roles init container. A nil client gets a default with a timeout.
func EnsureCRLConfig(ctx context.Context, hc *http.Client, addr, token, mount, crlURL string) error {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	write := func(path string, body map[string]any) error {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		url := strings.TrimRight(addr, "/") + "/v1/" + mount + "/" + path
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("X-Vault-Token", token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			return fmt.Errorf("openbao: write %s: %w", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
			return fmt.Errorf("openbao: write %s: %d %s", path, resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		return nil
	}
	// Short CRL lifetime so revocations take effect at the KDC quickly: the Heimdal KDC caches a CRL until its
	// nextUpdate, so it re-reads (and sees new revocations) about once per `expiry`. 1h bounds the KDC-side
	// revocation latency while keeping rebuilds/CDP refetches modest; auto_rebuild keeps a valid CRL published
	// at all times (rebuilt `grace_period` before expiry). Tune for your revocation-latency target vs load.
	if err := write("config/crl", map[string]any{
		"auto_rebuild":              true,
		"auto_rebuild_grace_period": "50m",
		"expiry":                    "1h",
	}); err != nil {
		return err
	}
	if crlURL != "" {
		if err := write("config/urls", map[string]any{
			"crl_distribution_points": []string{crlURL},
		}); err != nil {
			return err
		}
	}
	return nil
}
