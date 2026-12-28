package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestCertNotAfter(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Now().Add(42 * time.Hour).UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "kdc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     want,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	got, ok := certNotAfter(pemBytes)
	if !ok {
		t.Fatal("certNotAfter returned not-ok for a valid certificate")
	}
	if !got.Equal(want) {
		t.Errorf("NotAfter = %v, want %v", got, want)
	}

	// A PEM that holds no certificate must not yield a time.
	if _, ok := certNotAfter([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")); ok {
		t.Error("certNotAfter should reject a non-certificate PEM")
	}
}
