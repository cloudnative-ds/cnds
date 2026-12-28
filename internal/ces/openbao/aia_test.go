package openbao

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

// TestAIAExtensionDER builds the AIA/OCSP extension, stamps it into a certificate, and checks that x509 reads
// it back as the OCSP responder URL — proving the DER is a well-formed Authority Information Access extension.
func TestAIAExtensionDER(t *testing.T) {
	const url = "http://pki.example:8200/v1/pki-samba-poc/ocsp"
	der, err := aiaExtensionDER(url)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "revoke-victim"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}, Value: der},
		},
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.OCSPServer) != 1 || c.OCSPServer[0] != url {
		t.Fatalf("OCSPServer = %v, want [%s]", c.OCSPServer, url)
	}
}

// TestCelProgramEmbedsOCSP checks the CEL role program carries the AIA extension OID when OCSPURL is set.
func TestCelProgramEmbedsOCSP(t *testing.T) {
	p := DefaultCertProfile
	p.OCSPURL = "http://pki.example:8200/v1/pki-samba-poc/ocsp"
	prog, err := celProgram("TestTemplate", "user", p)
	if err != nil {
		t.Fatal(err)
	}
	vars, _ := prog["variables"].([]map[string]any)
	var certExpr string
	for _, v := range vars {
		if v["name"] == "cert" {
			certExpr, _ = v["expression"].(string)
		}
	}
	if certExpr == "" {
		t.Fatal("no cert expression")
	}
	// The AIA extension OID in the CEL program.
	if !strings.Contains(certExpr, "[1, 3, 6, 1, 5, 5, 7, 1, 1]") {
		t.Errorf("cert program missing AIA/OCSP extension OID:\n%s", certExpr)
	}
}
