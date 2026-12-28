package openbao

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var (
	oidEKUClientAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}       // id-kp-clientAuth
	oidEKUMSSCLogon  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2} // Microsoft Smart Card Logon
	oidEKUServerAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}       // id-kp-serverAuth
	oidEKUEmailProt  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}       // id-kp-emailProtection (S/MIME)
	oidEKUKDC        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}          // id-pkinit-KPKdc
	oidADOCSP        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1}      // id-ad-ocsp (AIA access method)
)

// kdcEKUExtensionDER builds the VALUE of a single extendedKeyUsage extension (2.5.29.37) carrying serverAuth
// AND id-pkinit-KPKdc. The KDC EKU has no x509.ExtKeyUsage enum value (like MS SC Logon), so the kdc role sets
// ExtKeyUsage empty and supplies this one extension — never both paths. It is the EKU a KDC certificate needs
// for PKINIT (the KDC cert must be CA-signed by a client CA; see pkinit.KDCSANDer).
func kdcEKUExtensionDER() ([]byte, error) {
	return asn1.Marshal([]asn1.ObjectIdentifier{oidEKUServerAuth, oidEKUKDC})
}

// logonEKUExtensionDER builds the VALUE of a single extendedKeyUsage extension (2.5.29.37) carrying
// clientAuth AND Microsoft Smart Card Logon (S-10 C). MS SC Logon has no Go x509.ExtKeyUsage enum value, so
// it cannot be expressed through the template's ExtKeyUsage field; the logon role sets ExtKeyUsage to empty
// and supplies THIS one extension instead — never both, which would yield two 2.5.29.37 extensions (an
// invalid certificate). The value is a DER SEQUENCE OF KeyPurposeId.
func logonEKUExtensionDER() ([]byte, error) {
	return asn1.Marshal([]asn1.ObjectIdentifier{oidEKUClientAuth, oidEKUMSSCLogon})
}

// smimeEKUExtensionDER builds the VALUE of a single extendedKeyUsage extension (2.5.29.37) carrying
// clientAuth AND emailProtection (id-kp-emailProtection, the EKU Outlook/Windows require for S/MIME signing
// and encryption). emailProtection does have a Go x509.ExtKeyUsage enum value, but we hand-build the one
// extension (like logon/kdc) and leave the template's ExtKeyUsage empty — this keeps exactly one 2.5.29.37
// extension and does not rely on OpenBao's CEL EKU enum mapping. The value is a DER SEQUENCE OF KeyPurposeId.
func smimeEKUExtensionDER() ([]byte, error) {
	return asn1.Marshal([]asn1.ObjectIdentifier{oidEKUClientAuth, oidEKUEmailProt})
}

// cdpExtensionDER builds the VALUE of a cRLDistributionPoints extension (2.5.29.31) with one HTTP URL, so a
// client can fetch the CA's CRL and check revocation — without it Windows treats the chain as revocation
// -unknown and (for smartcard logon) rejects it. Structure: SEQ{ SEQ{ [0]{ [0]{ [6]IA5String url }}}}. The
// URL is operator config (the mount's client-reachable CRL endpoint), so it is baked in as a constant here
// rather than threaded per-request.
func cdpExtensionDER(url string) ([]byte, error) {
	uriDER, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, IsCompound: false, Bytes: []byte(url)})
	if err != nil {
		return nil, err
	}
	fullNameDER, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: uriDER})
	if err != nil {
		return nil, err
	}
	distPointDER, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: fullNameDER})
	if err != nil {
		return nil, err
	}
	dpDER, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: distPointDER})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: dpDER})
}

// aiaExtensionDER builds the VALUE of an Authority Information Access extension (1.3.6.1.5.5.7.1.1) with one
// OCSP responder URL, so a client can check revocation by a point query (id-ad-ocsp) instead of fetching the
// whole CRL. Structure: SEQ{ AccessDescription SEQ{ accessMethod OID(id-ad-ocsp), accessLocation [6]IA5String
// url } }. Like the CDP, the URL is operator config (the mount's client-reachable OCSP endpoint), baked in as
// a constant here.
func aiaExtensionDER(url string) ([]byte, error) {
	methodDER, err := asn1.Marshal(oidADOCSP)
	if err != nil {
		return nil, err
	}
	locDER, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, IsCompound: false, Bytes: []byte(url)})
	if err != nil {
		return nil, err
	}
	adDER, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(methodDER, locDER...)})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: adDER})
}

// celByteLiteral renders DER bytes as a CEL bytes-literal body (\xNN...), for embedding a constant extension
// value inside a CEL program expression.
func celByteLiteral(der []byte) string {
	var b strings.Builder
	for _, c := range der {
		fmt.Fprintf(&b, "\\x%02x", c)
	}
	return b.String()
}

// celProgram builds the OpenBao CEL PKI program that issues one template's certificate. Subject (CN + DNS
// SAN) comes from the request parameters the gateway supplies from the Kerberos-authenticated identity — a
// machine-autoenrollment template carries no ENROLLEE_SUPPLIES_SUBJECT bit, so its CSR is subjectless and the
// CA must name the cert itself, never from the CSR. Key usage, EKU, validity and the certificate-template
// extension come from the CertProfile (the same source the CEP policy uses, so the two cannot drift); the
// extension is embedded as a constant rather than copied from the CSR. NotBefore is back-dated for clock
// skew — leaving NotBefore/NotAfter unset yields an epoch-1970 cert Windows rejects (0x800b0101).
func celProgram(templateName, kind string, p CertProfile) (map[string]any, error) {
	extDER, err := TemplateExtensionDER(templateName)
	if err != nil {
		return nil, err
	}
	// szOID_CERTIFICATE_TEMPLATE = 1.3.6.1.4.1.311.21.7 — the per-template extension, a constant DER embedded
	// so Windows autoenroll is idempotent (it recognises the template and doesn't re-enrol each cycle).
	templateExt := fmt.Sprintf(`PKIX.Extension{ Id: [1, 3, 6, 1, 4, 1, 311, 21, 7], Critical: false, Value: b"%s" }`, celByteLiteral(extDER))
	// cdpExt is an optional trailing ExtraExtensions element: a cRLDistributionPoints extension pointing at the
	// mount's CRL. Baked in for every kind when the operator configured a client-reachable URL (CertProfile
	// .CDPURL); empty otherwise. Each kind appends it after its own extensions with a trailing %s.
	// cdpExt carries the trailing revocation extensions appended to every kind's ExtraExtensions via one %s:
	// the cRLDistributionPoints (2.5.29.31, CDPURL) and the Authority Information Access / OCSP
	// (1.3.6.1.5.5.7.1.1, OCSPURL). Each is included only when its URL is configured; both empty = nothing
	// appended.
	cdpExt := ""
	if p.CDPURL != "" {
		der, derr := cdpExtensionDER(p.CDPURL)
		if derr != nil {
			return nil, derr
		}
		cdpExt = fmt.Sprintf(`, PKIX.Extension{ Id: [2, 5, 29, 31], Critical: false, Value: b"%s" }`, celByteLiteral(der))
	}
	if p.OCSPURL != "" {
		der, derr := aiaExtensionDER(p.OCSPURL)
		if derr != nil {
			return nil, derr
		}
		cdpExt += fmt.Sprintf(`, PKIX.Extension{ Id: [1, 3, 6, 1, 5, 5, 7, 1, 1], Critical: false, Value: b"%s" }`, celByteLiteral(der))
	}
	var cert string
	switch kind {
	case "user":
		// User certificate: subject CN from the authenticated identity (no DNS SAN — a user is not a host),
		// client-auth EKU only, and a UPN otherName SAN (2.5.29.17). The gateway builds that SAN's DER from the
		// Kerberos identity and passes it as base64 in request.san_der_b64; the CEL decodes it into the cert.
		cert = fmt.Sprintf(`CertTemplate{
  Subject: PKIX.Name{ CommonName: request.common_name },
  NotBefore: now - duration("10m"),
  NotAfter: now + duration("%ds"),
  KeyUsage: %d,
  ExtKeyUsage: [2],
  ExtraExtensions: [ %s, PKIX.Extension{ Id: [2, 5, 29, 17], Critical: false, Value: base64.decode(request.san_der_b64) }%s ],
}`, p.ValiditySeconds, p.KeyUsageMask, templateExt, cdpExt)
	case "smime":
		// S/MIME certificate: a user template (CN + UPN/email SAN, no DNS) whose EKU carries clientAuth AND
		// emailProtection. Like logon, ExtKeyUsage is left empty and a SINGLE hand-built 2.5.29.37 extension
		// supplies both key purposes — never both paths, which would emit two EKU extensions. KeyUsage adds
		// keyEncipherment (encrypt) alongside digitalSignature (sign) so the cert serves both S/MIME signing and
		// encryption. The SAN (UPN otherName + rfc822 email) is built by the signer and carried in
		// request.san_der_b64.
		ekuDER, derr := smimeEKUExtensionDER()
		if derr != nil {
			return nil, derr
		}
		ekuExt := fmt.Sprintf(`PKIX.Extension{ Id: [2, 5, 29, 37], Critical: false, Value: b"%s" }`, celByteLiteral(ekuDER))
		cert = fmt.Sprintf(`CertTemplate{
  Subject: PKIX.Name{ CommonName: request.common_name },
  NotBefore: now - duration("10m"),
  NotAfter: now + duration("%ds"),
  KeyUsage: %d,
  ExtKeyUsage: [],
  ExtraExtensions: [ %s, %s, PKIX.Extension{ Id: [2, 5, 29, 17], Critical: false, Value: base64.decode(request.san_der_b64) }%s ],
}`, p.ValiditySeconds, p.KeyUsageMask|int(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment), templateExt, ekuExt, cdpExt)
	case "logon":
		// Logon certificate (S-10 C): like the user template (CN + UPN SAN, no DNS), but the EKU must carry
		// Smart Card Logon, which has no x509.ExtKeyUsage enum value. So ExtKeyUsage is empty and a SINGLE
		// hand-built extendedKeyUsage extension carries clientAuth + SC Logon — never both paths, which would
		// emit two 2.5.29.37 extensions. digitalSignature is forced into the key usage: the MIT KDC rejects a
		// logon certificate that lacks it once scLogin EKU checking is on.
		ekuDER, derr := logonEKUExtensionDER()
		if derr != nil {
			return nil, derr
		}
		ekuExt := fmt.Sprintf(`PKIX.Extension{ Id: [2, 5, 29, 37], Critical: false, Value: b"%s" }`, celByteLiteral(ekuDER))
		cert = fmt.Sprintf(`CertTemplate{
  Subject: PKIX.Name{ CommonName: request.common_name },
  NotBefore: now - duration("10m"),
  NotAfter: now + duration("%ds"),
  KeyUsage: %d,
  ExtKeyUsage: [],
  ExtraExtensions: [ %s, %s, PKIX.Extension{ Id: [2, 5, 29, 17], Critical: false, Value: base64.decode(request.san_der_b64) }%s ],
}`, p.ValiditySeconds, p.KeyUsageMask|int(x509.KeyUsageDigitalSignature), templateExt, ekuExt, cdpExt)
	case "logonsid":
		// Logon certificate WITH the strong SID binding (KB5014754): clientAuth + SC Logon EKU, the UPN SAN,
		// AND the szOID-NTDS-CA-SECURITY-EXT extension (SID), without which samba's Heimdal KDC refuses the
		// logon ("certificate not allowed to impersonate principal"). The SID extension DER is supplied as
		// request.sid_der_b64 (built by pkinit.SIDExtensionDER from the account SID).
		ekuDER, derr := logonEKUExtensionDER()
		if derr != nil {
			return nil, derr
		}
		ekuExt := fmt.Sprintf(`PKIX.Extension{ Id: [2, 5, 29, 37], Critical: false, Value: b"%s" }`, celByteLiteral(ekuDER))
		cert = fmt.Sprintf(`CertTemplate{
  Subject: PKIX.Name{ CommonName: request.common_name },
  NotBefore: now - duration("10m"),
  NotAfter: now + duration("%ds"),
  KeyUsage: %d,
  ExtKeyUsage: [],
  ExtraExtensions: [ %s, %s, PKIX.Extension{ Id: [2, 5, 29, 17], Critical: false, Value: base64.decode(request.san_der_b64) }, PKIX.Extension{ Id: [1, 3, 6, 1, 4, 1, 311, 25, 2], Critical: false, Value: base64.decode(request.sid_der_b64) }%s ],
}`, p.ValiditySeconds, p.KeyUsageMask|int(x509.KeyUsageDigitalSignature), templateExt, ekuExt, cdpExt)
	case "kdc":
		// KDC certificate for PKINIT: EKU serverAuth + id-pkinit-KPKdc (no Go enum for the latter, so one
		// hand-built 2.5.29.37 extension and empty ExtKeyUsage, like logon), and a SAN (dNSName + id-pkinit-san
		// krbtgt/REALM) supplied as request.san_der_b64 by pkinit.KDCSANDer. The cert is CA-signed here (not
		// self-issued by the agent) because MIT since 2024 requires the KDC cert to validate against the client
		// PKINIT CAs. No DNSNames field — the SAN is fully carried by san_der_b64.
		ekuDER, derr := kdcEKUExtensionDER()
		if derr != nil {
			return nil, derr
		}
		ekuExt := fmt.Sprintf(`PKIX.Extension{ Id: [2, 5, 29, 37], Critical: false, Value: b"%s" }`, celByteLiteral(ekuDER))
		cert = fmt.Sprintf(`CertTemplate{
  Subject: PKIX.Name{ CommonName: request.common_name },
  NotBefore: now - duration("10m"),
  NotAfter: now + duration("%ds"),
  KeyUsage: %d,
  ExtKeyUsage: [],
  ExtraExtensions: [ %s, %s, PKIX.Extension{ Id: [2, 5, 29, 17], Critical: false, Value: base64.decode(request.san_der_b64) }%s ],
}`, p.ValiditySeconds, p.KeyUsageMask|int(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment), templateExt, ekuExt, cdpExt)
	default:
		eku := make([]string, len(p.ExtKeyUsages))
		for i, v := range p.ExtKeyUsages {
			eku[i] = strconv.Itoa(v)
		}
		cert = fmt.Sprintf(`CertTemplate{
  Subject: PKIX.Name{ CommonName: request.common_name },
  DNSNames: [request.common_name],
  NotBefore: now - duration("10m"),
  NotAfter: now + duration("%ds"),
  KeyUsage: %d,
  ExtKeyUsage: [%s],
  ExtraExtensions: [ %s%s ],
}`, p.ValiditySeconds, p.KeyUsageMask, strings.Join(eku, ", "), templateExt, cdpExt)
	}

	return map[string]any{
		"variables": []map[string]any{
			{"name": "ok", "expression": "size(request.common_name) > 0"},
			{"name": "cert", "expression": cert},
			{"name": "output", "expression": fmt.Sprintf(`ValidationOutput{ template: cert, issuer_ref: %q }`, p.issuerRef())},
			{"name": "err", "expression": "'common_name required (machine-autoenroll CSR is subjectless; the CA names the cert)'"},
		},
		"expression": "ok ? output : err",
	}, nil
}

// KDCCELProgram returns the CEL PKI program that issues a KDC PKINIT certificate (EKU serverAuth +
// id-pkinit-KPKdc, SAN from san_der_b64). Exported for the KDC-cert provisioning path; it is the kdc-kind
// counterpart of the user/machine programs EnsureCELRole builds.
func KDCCELProgram(templateName string, p CertProfile) (map[string]any, error) {
	return celProgram(templateName, "kdc", p)
}

// LogonSIDCELProgram returns the CEL PKI program that issues a user logon certificate carrying the strong SID
// binding (KB5014754): clientAuth + SC Logon EKU, UPN SAN (san_der_b64) and the szOID-NTDS-CA-SECURITY-EXT
// SID extension (sid_der_b64).
func LogonSIDCELProgram(templateName string, p CertProfile) (map[string]any, error) {
	return celProgram(templateName, "logonsid", p)
}

// EnsureCELRole creates or updates the OpenBao CEL PKI role that issues certificates for a template. It is the
// issuance counterpart of the CEP policy and derives from the same CertProfile. The token must be allowed to
// write <mount>/cel/roles/<role>; this is a control-plane privilege (the operator's provisioning token), kept
// separate from the enrolling ces-server token, which stays scoped to <mount>/cel/sign/<role> — so a
// compromised ces-server can request signatures but cannot rewrite the issuance rules (key usage, EKU, the
// fixed template extension) the role enforces.
func EnsureCELRole(ctx context.Context, hc *http.Client, addr, token, mount, role, templateName, kind string, p CertProfile) error {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	prog, err := celProgram(templateName, kind, p)
	if err != nil {
		return fmt.Errorf("openbao: build cel program for %q: %w", templateName, err)
	}
	body, err := json.Marshal(map[string]any{"cel_program": prog})
	if err != nil {
		return err
	}
	url := strings.TrimRight(addr, "/") + "/v1/" + mount + "/cel/roles/" + role
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("openbao: ensure cel role %q: %w", role, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("openbao: ensure cel role %q: %d %s", role, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}
