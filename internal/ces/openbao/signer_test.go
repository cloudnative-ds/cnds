package openbao

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"testing"
	"time"

	"github.com/Exonical/go-ces/backend"
)

// TestSignerEnrollIntegration enrolls a CSR against a real OpenBao/Vault PKI. It is skipped unless
// BAO_ADDR/BAO_TOKEN/BAO_MOUNT are set (e.g. via `kubectl port-forward svc/openbao-internal 8200`), so it
// never runs in the normal unit suite. Proves the ADCS-replacement signing half end to end.
func TestSignerEnrollIntegration(t *testing.T) {
	addr, tok, mount := os.Getenv("BAO_ADDR"), os.Getenv("BAO_TOKEN"), os.Getenv("BAO_MOUNT")
	if addr == "" || tok == "" || mount == "" {
		t.Skip("set BAO_ADDR/BAO_TOKEN/BAO_MOUNT to run the OpenBao integration test")
	}
	role := os.Getenv("BAO_ROLE")
	if role == "" {
		role = "server"
	}
	s := NewSigner(Config{Addr: addr, Token: tok, Mount: mount, DefaultRole: role})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "poc.cnds.test"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}

	res, err := s.Enroll(ctx, csr, "") // empty template -> DefaultRole
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if res.Status != backend.Issued || res.Certificate == nil {
		t.Fatalf("not issued: status=%d msg=%q", res.Status, res.Message)
	}
	if res.Certificate.Subject.CommonName != "poc.cnds.test" {
		t.Fatalf("issued CN = %q, want poc.cnds.test", res.Certificate.Subject.CommonName)
	}
	// The issued cert must chain to the engine's CA.
	caDER, err := s.CACertificate(ctx)
	if err != nil {
		t.Fatalf("CA fetch: %v", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := res.Certificate.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("issued cert does not chain to PKI CA: %v", err)
	}
	t.Logf("issued cert serial %s, valid %s..%s", res.Certificate.SerialNumber, res.Certificate.NotBefore, res.Certificate.NotAfter)
}
