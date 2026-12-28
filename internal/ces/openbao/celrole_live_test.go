//go:build celive

// Live validation of EnsureCELRole against a real OpenBao (run: go test -tags celive -run EnsureCELRoleLive).
// Gated so it never runs in normal/CI builds. Needs BAO_ADDR, BAO_TOKEN_LIVE, BAO_MOUNT.
package openbao

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestEnsureCELRoleLive(t *testing.T) {
	addr, token, mount := os.Getenv("BAO_ADDR"), os.Getenv("BAO_TOKEN_LIVE"), os.Getenv("BAO_MOUNT")
	if addr == "" || token == "" || mount == "" {
		t.Skip("set BAO_ADDR / BAO_TOKEN_LIVE / BAO_MOUNT")
	}
	ctx := context.Background()
	const role = "server-optest"
	if err := EnsureCELRole(ctx, nil, addr, token, mount, role, "Machine", "machine", DefaultCertProfile); err != nil {
		t.Fatalf("EnsureCELRole: %v", err)
	}

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key) // subjectless, like Windows
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	body, _ := json.Marshal(map[string]string{"csr": string(csrPEM), "common_name": "optest.corp.cnds.test"})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(addr, "/")+"/v1/"+mount+"/cel/sign/"+role, strings.NewReader(string(body)))
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cel/sign: %d %s", resp.StatusCode, raw)
	}
	var out struct {
		Data struct {
			Certificate string `json:"certificate"`
		} `json:"data"`
	}
	_ = json.Unmarshal(raw, &out)
	block, _ := pem.Decode([]byte(out.Data.Certificate))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	wantKU := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageKeyAgreement
	hasTmpl := false
	for _, e := range cert.Extensions {
		if e.Id.String() == "1.3.6.1.4.1.311.21.7" {
			hasTmpl = true
		}
	}
	t.Logf("subject=%q issuer=%q keyUsage=%d(want %d) eku=%v tmplExt=%v notBefore=%s notAfter=%s (%.0fd)",
		cert.Subject.CommonName, cert.Issuer.CommonName, cert.KeyUsage, wantKU, cert.ExtKeyUsage, hasTmpl,
		cert.NotBefore.Format("2006-01-02T15:04"), cert.NotAfter.Format("2006-01-02T15:04"),
		cert.NotAfter.Sub(cert.NotBefore).Hours()/24)
	if cert.Subject.CommonName != "optest.corp.cnds.test" {
		t.Errorf("CN=%q (subject must come from the param, not the empty CSR)", cert.Subject.CommonName)
	}
	if cert.KeyUsage != wantKU {
		t.Errorf("keyUsage=%d want %d", cert.KeyUsage, wantKU)
	}
	if !hasTmpl {
		t.Error("missing certificate-template extension 1.3.6.1.4.1.311.21.7")
	}
	if cert.NotBefore.After(cert.NotAfter) || cert.NotAfter.Year() < 2026 {
		t.Errorf("bad validity window %s..%s", cert.NotBefore, cert.NotAfter)
	}
}
