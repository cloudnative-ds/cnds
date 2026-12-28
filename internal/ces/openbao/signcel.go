package openbao

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// SignCEL signs a CSR through a CEL PKI role (<mount>/cel/sign/<role>) and returns the issued certificate and
// its issuing CA (both PEM). sanDER is the subjectAltName DER the role stamps from request.san_der_b64 (for
// the KDC role: dNSName + id-pkinit-san). The token needs `update` on <mount>/cel/sign/<role>. Used by the
// KDC-certificate enroller init container so the agent never holds a CA key. A nil client
// gets a default with a timeout.
func SignCEL(ctx context.Context, hc *http.Client, addr, token, mount, role, commonName string, csrPEM, sanDER []byte) (certPEM, caPEM string, err error) {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	body, _ := json.Marshal(map[string]any{
		"csr":         string(csrPEM),
		"common_name": commonName,
		"san_der_b64": base64.StdEncoding.EncodeToString(sanDER),
		"format":      "pem",
	})
	url := strings.TrimRight(addr, "/") + "/v1/" + mount + "/cel/sign/" + role
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("openbao: sign KDC cert via %q: %w", role, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<18))
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("openbao: sign KDC cert via %q: %d %s", role, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Data struct {
			Certificate string `json:"certificate"`
			IssuingCA   string `json:"issuing_ca"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", "", fmt.Errorf("openbao: decode KDC sign response: %w", err)
	}
	if out.Data.Certificate == "" {
		return "", "", fmt.Errorf("openbao: sign KDC cert via %q: empty certificate in response", role)
	}
	return out.Data.Certificate, out.Data.IssuingCA, nil
}
