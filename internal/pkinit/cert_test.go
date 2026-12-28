package pkinit

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"testing"
	"time"
)

func parse(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(certPEM)
	if b == nil {
		t.Fatal("no PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return c
}

var oidSANtest = asn1.ObjectIdentifier{2, 5, 29, 17}

func TestKDCCert(t *testing.T) {
	certPEM, keyPEM, err := KDCCert("EXAMPLE.ORG", "dc.example.org", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := pem.Decode(keyPEM); b == nil {
		t.Fatal("key not PEM")
	}
	c := parse(t, certPEM)
	// pkInitKDC EKU present (as an unknown EKU OID).
	found := false
	for _, oid := range c.UnknownExtKeyUsage {
		if oid.Equal(oidKDCEKU) {
			found = true
		}
	}
	if !found {
		t.Error("id-pkinit-KPKdc EKU missing")
	}
	// SAN extension decodes as a valid GeneralNames SEQUENCE and carries the dNSName + an otherName.
	var san []asn1.RawValue
	for _, e := range c.Extensions {
		if e.Id.Equal(oidSANtest) {
			if _, err := asn1.Unmarshal(e.Value, &san); err != nil {
				t.Fatalf("SAN not a valid SEQUENCE: %v", err)
			}
		}
	}
	if len(san) != 2 {
		t.Fatalf("want 2 SAN GeneralNames, got %d", len(san))
	}
	if san[0].Tag != 2 { // dNSName [2]
		t.Errorf("first SAN should be dNSName [2], got tag %d", san[0].Tag)
	}
	if san[1].Tag != 0 { // otherName [0]
		t.Errorf("second SAN should be otherName [0], got tag %d", san[1].Tag)
	}
}

func TestClientCertChains(t *testing.T) {
	ca, caKey, caPEM, err := CA("test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ClientCert(ca, caKey, "user@EXAMPLE.ORG", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf := parse(t, certPEM)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("append CA")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("client cert does not chain to CA: %v", err)
	}
}
