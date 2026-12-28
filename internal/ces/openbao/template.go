package openbao

import (
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"strconv"
	"strings"
)

// CertProfile is the single source of truth for a template's issuance parameters. BOTH the CEP policy
// advertised to Windows and the CEL issuance role derive from it, so the two cannot drift. A drift is the
// worst failure mode here: once the issued cert carries the certificate-template extension, Windows validates
// it against what the CEP policy advertised, and a mismatch makes it reject the cert with no clear error
// (observed as event 6/13, 0x800b0101 for the validity case).
type CertProfile struct {
	ValiditySeconds int64 // issued-cert lifetime
	RenewalSeconds  int64 // window before expiry in which Windows renews (CEP certificateValidity; rotation)
	KeyUsageMask    int   // x509.KeyUsage bitmask (DigitalSignature|KeyEncipherment|KeyAgreement = 1|4|16 = 21)
	ExtKeyUsages    []int // x509.ExtKeyUsage enum values (1=ServerAuth, 2=ClientAuth)
	// CDPURL, when set, is the full client-reachable CRL URL (e.g. http://pki:8200/v1/pki-samba-poc/crl)
	// embedded as a cRLDistributionPoints extension in every issued cert, so Windows can check revocation.
	// Empty = no distribution point (a cert without one is treated as revocation-unknown by strict verifiers).
	CDPURL string
	// OCSPURL, when set, is the full client-reachable OCSP responder URL (e.g. http://pki:8200/v1/pki-samba-poc
	// /ocsp) embedded as an Authority Information Access (id-ad-ocsp) extension in every issued cert, so a
	// client can check revocation by a point query instead of fetching the whole CRL. Empty = no AIA.
	OCSPURL string
	// IssuerRef names the OpenBao PKI issuer (name or id) the CEL role signs with. Empty = "default".
	// Giving the logon template a DEDICATED issuer (and publishing ONLY that issuer in NTAuth + the KDC
	// anchors) is what removes Domain-Admin-equivalence from the other templates' tokens: a certificate
	// signed by any other issuer cannot be used for PKINIT logon, whatever its SID. and
	// audit/CES-HARDENING-PLAN.md (#2).
	IssuerRef string
}

// issuerRef returns the configured issuer name, defaulting to OpenBao's "default" issuer.
func (p CertProfile) issuerRef() string {
	if p.IssuerRef == "" {
		return "default"
	}
	return p.IssuerRef
}

// DefaultCertProfile issues a 30-day machine TLS certificate (server+client auth), renewed in roughly the
// last third of its life. Matches the cert the validated end-to-end Windows autoenrollment produced.
var DefaultCertProfile = CertProfile{
	ValiditySeconds: 30 * 24 * 3600, // 30d
	RenewalSeconds:  10 * 24 * 3600, // 10d
	KeyUsageMask:    1 | 4 | 16,     // DigitalSignature | KeyEncipherment | KeyAgreement
	ExtKeyUsages:    []int{1, 2},    // ServerAuth, ClientAuth
}

// TemplateOID derives a stable certificate-template OID for a template name, under the Microsoft template
// arc 1.3.6.1.4.1.311.21.8 (as AD CS does). Windows keys the enrollment policy on this OID (CEP group 9),
// and it is the identity embedded in the cert's certificate-template extension (below). Components are kept
// under 2^31 (>>1) so every arc fits an MS-XCEP uint32.
func TemplateOID(name string) string {
	h := sha256.Sum256([]byte("github.com/cloudnative-ds/cnds/ces/" + name))
	parts := make([]string, 8)
	for i := range 8 {
		parts[i] = strconv.FormatUint(uint64(binary.BigEndian.Uint32(h[i*4:i*4+4])>>1), 10)
	}
	return "1.3.6.1.4.1.311.21.8." + strings.Join(parts, ".")
}

// msCertificateTemplate is the MS CertificateTemplateOID extension value (szOID_CERTIFICATE_TEMPLATE,
// 1.3.6.1.4.1.311.21.7): SEQUENCE { templateID OID, major INTEGER, minor INTEGER } (MS-WCCE 2.2.2.7.7.2).
type msCertificateTemplate struct {
	TemplateID asn1.ObjectIdentifier
	Major      int
	Minor      int
}

// TemplateExtensionDER builds the CertificateTemplateOID extension value (DER) for a template name. Windows
// requires this in the issued cert to recognise it as the template's cert (else it re-enrolls every cycle),
// and requires the matching OID in the CEP policy's attributes/extensions (else ERROR_INVALID_DATA).
func TemplateExtensionDER(name string) ([]byte, error) {
	parts := strings.Split(TemplateOID(name), ".")
	oid := make(asn1.ObjectIdentifier, len(parts))
	for i, s := range parts {
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, err
		}
		oid[i] = n
	}
	return asn1.Marshal(msCertificateTemplate{TemplateID: oid, Major: 100, Minor: 0})
}
