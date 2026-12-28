// Package pkinit forges the certificates PKINIT (certificate logon) needs but that no standard issuer
// produces: the KDC certificate carries the id-pkinit-KPKdc EKU and the id-pkinit-san otherName (a
// KRB5PrincipalName, not a UTF8 string), and client certificates carry a Microsoft UPN otherName. The KDC
// certificate is self-issued: the agent holds only its own service key, never a CA key.
package pkinit

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"
)

var (
	oidKDCEKU            = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}          // id-pkinit-KPKdc
	oidPKINITSAN         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 2}             // id-pkinit-san (KRB5PrincipalName)
	oidMSUPN             = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3} // Microsoft userPrincipalName
	oidMSSCLogon         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2} // Microsoft smart-card logon
	oidSAN               = asn1.ObjectIdentifier{2, 5, 29, 17}                    // subjectAltName
	oidNTDSObjSID        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2, 1} // szOID_NTDS_OBJECTSID
	OIDNTDSCASecurityExt = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2}    // szOID_NTDS_CA_SECURITY_EXT
)

// SIDExtensionDER builds the VALUE of the szOID-NTDS-CA-SECURITY-EXT (1.3.6.1.4.1.311.25.2) certificate
// extension: a GeneralNames SEQUENCE holding one otherName (type-id szOID_NTDS_OBJECTSID) whose value is an
// OCTET STRING of the account SID in string form ("S-1-5-21-..."). This is the strong certificate mapping
// Windows and samba (KB5014754) require to bind a logon certificate to an account; without it the KDC
// answers "certificate not allowed to impersonate principal". The caller stamps it under OIDNTDSCASecurityExt.
func SIDExtensionDER(sid string) ([]byte, error) {
	octet, err := asn1.Marshal([]byte(sid))
	if err != nil {
		return nil, err
	}
	gn, err := otherNameGeneralName(oidNTDSObjSID, octet)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal([]asn1.RawValue{gn})
}

// generalString wraps a value as an ASN.1 GeneralString (tag 27), KerberosString in RFC 4120.
func generalString(s string) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: 27, IsCompound: false, Bytes: []byte(s)}
}

// principalName is PrincipalName ::= SEQUENCE { name-type [0] Int32, name-string [1] SEQUENCE OF KerberosString }.
type principalName struct {
	NameType   int             `asn1:"explicit,tag:0"`
	NameString []asn1.RawValue `asn1:"explicit,tag:1"`
}

// explicitTag wraps an already-marshalled value in [tag] EXPLICIT. asn1.Marshal of an asn1.RawValue field
// ignores an `explicit` struct tag and drops the wrapper, so [0]/[1] context tags must be built by hand.
func explicitTag(tag int, inner []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner}
}

// krbSAN builds the id-pkinit-san otherName for a Kerberos principal (nameType + components, e.g.
// krbtgt/REALM), as the GeneralName CHOICE [0] used inside subjectAltName. KRB5PrincipalName ::= SEQUENCE {
// realm [0] Realm, principalName [1] PrincipalName }; both fields carry context tags built by hand.
func krbSAN(realm string, nameType int, components ...string) (asn1.RawValue, error) {
	comps := make([]asn1.RawValue, len(components))
	for i, c := range components {
		comps[i] = generalString(c)
	}
	pnDER, err := asn1.Marshal(principalName{NameType: nameType, NameString: comps})
	if err != nil {
		return asn1.RawValue{}, err
	}
	realmDER, err := asn1.Marshal(generalString(realm))
	if err != nil {
		return asn1.RawValue{}, err
	}
	princDER, err := asn1.Marshal(struct {
		Realm         asn1.RawValue
		PrincipalName asn1.RawValue
	}{explicitTag(0, realmDER), explicitTag(1, pnDER)})
	if err != nil {
		return asn1.RawValue{}, err
	}
	return otherNameGeneralName(oidPKINITSAN, princDER)
}

// upnSAN builds the Microsoft UPN otherName (a UTF8String) as a GeneralName [0].
func upnSAN(upn string) (asn1.RawValue, error) {
	utf8, err := asn1.MarshalWithParams(upn, "utf8")
	if err != nil {
		return asn1.RawValue{}, err
	}
	return otherNameGeneralName(oidMSUPN, utf8)
}

// otherNameGeneralName builds the SAN GeneralName otherName [0] { type-id OID, value [0] EXPLICIT <valueDER> }.
// The value must be wrapped by hand in [0] EXPLICIT: asn1.Marshal emits a RawValue verbatim and ignores an
// `explicit` struct tag, which otherwise drops the wrapper and yields a certificate OpenSSL rejects.
func otherNameGeneralName(oid asn1.ObjectIdentifier, valueDER []byte) (asn1.RawValue, error) {
	explicitValue := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: valueDER}
	on := struct {
		TypeID asn1.ObjectIdentifier
		Value  asn1.RawValue
	}{oid, explicitValue}
	der, err := asn1.Marshal(on)
	if err != nil {
		return asn1.RawValue{}, err
	}
	// Re-tag the SEQUENCE as context [0] IMPLICIT (the otherName choice of GeneralName).
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: seq.Bytes}, nil
}

// sanExtension marshals a set of GeneralNames into the subjectAltName extension.
func sanExtension(names ...asn1.RawValue) (pkix.Extension, error) {
	der, err := asn1.Marshal(names)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: oidSAN, Critical: false, Value: der}, nil
}

func newKey() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) }

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	return n
}

func encode(certDER []byte, key *rsa.PrivateKey) (certPEM, keyPEM []byte, err error) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// KDCCert forges a self-issued KDC certificate for PKINIT: EKU serverAuth + id-pkinit-KPKdc, SAN dNSName +
// id-pkinit-san(krbtgt/REALM@REALM). It returns the certificate and its private key, PEM-encoded.
func KDCCert(realm, dnsName string, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	key, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	krbtgt, err := krbSAN(realm, 2 /* NT-SRV-INST */, "krbtgt", realm)
	if err != nil {
		return nil, nil, err
	}
	dns := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(dnsName)} // dNSName [2] IA5String
	san, err := sanExtension(dns, krbtgt)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidKDCEKU},
		BasicConstraintsValid: true,
		ExtraExtensions:       []pkix.Extension{san},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create KDC certificate: %w", err)
	}
	return encode(der, key)
}

// KDCSANDer returns the DER value of a subjectAltName extension carrying the dNSName and the id-pkinit-san
// (krbtgt/REALM) that a KDC certificate needs, so an external CA (go-ces) can stamp it via san_der_b64 when
// it — not the agent — signs the KDC certificate. MIT KDCs since a 2024 hardening require the KDC's own
// certificate to validate against the client-PKINIT CAs, so it must be CA-signed (not self-issued); only the
// CA holds the key, and only this code can build the KRB5PrincipalName otherName that OpenBao cannot.
func KDCSANDer(realm, dnsName string) ([]byte, error) {
	krbtgt, err := krbSAN(realm, 2 /* NT-SRV-INST */, "krbtgt", realm)
	if err != nil {
		return nil, err
	}
	dns := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(dnsName)}
	ext, err := sanExtension(dns, krbtgt)
	if err != nil {
		return nil, err
	}
	return ext.Value, nil
}

// UPNSANDer returns the DER value of a subjectAltName extension carrying one Microsoft UPN otherName, for an
// external CA (go-ces) to stamp via san_der_b64.
func UPNSANDer(upn string) ([]byte, error) {
	gn, err := upnSAN(upn)
	if err != nil {
		return nil, err
	}
	ext, err := sanExtension(gn)
	if err != nil {
		return nil, err
	}
	return ext.Value, nil
}

// CA forges a self-signed CA used to issue client (user) certificates in tests and the no-VM proof. In
// production the client CA is external (Vault/OpenBAO via cert-manager); only its certificate is published
// into NTAuth (SambaTrustedCA, V7a).
// KDCKeyAndCSR generates an RSA key and a PKCS#10 CSR for a KDC PKINIT certificate (CN = the DC FQDN), plus
// the DER of the KDC's subjectAltName (dNSName + id-pkinit-san krbtgt/REALM). The CA names the cert and stamps
// that SAN from this DER (the CEL "kdc" role reads san_der_b64), so the CSR itself carries only the key and
// CN. Used by the enroller init container to obtain a CA-signed KDC cert from OpenBao (the
// agent never holds a CA key; the CA signs the CSR).
func KDCKeyAndCSR(realm, dnsName string) (keyPEM, csrPEM, sanDER []byte, err error) {
	key, err := newKey()
	if err != nil {
		return nil, nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: dnsName}}, key)
	if err != nil {
		return nil, nil, nil, err
	}
	if sanDER, err = KDCSANDer(realm, dnsName); err != nil {
		return nil, nil, nil, err
	}
	csrPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return keyPEM, csrPEM, sanDER, nil
}

func CA(cn string, validity time.Duration) (cert *x509.Certificate, key *rsa.PrivateKey, certPEM []byte, err error) {
	key, err = newKey()
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(validity),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// ClientCert issues a user certificate for PKINIT logon: EKU clientAuth + smart-card logon, SAN otherName UPN.
func ClientCert(ca *x509.Certificate, caKey *rsa.PrivateKey, upn string, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	key, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	san, err := upnSAN(upn)
	if err != nil {
		return nil, nil, err
	}
	sanExt, err := sanExtension(san)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: upn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(validity),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{oidMSSCLogon},
		ExtraExtensions:    []pkix.Extension{sanExt},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	return encode(der, key)
}
