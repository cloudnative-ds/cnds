// Package openbao implements the go-ces backend interfaces (Signer, PolicyProvider) on top of an existing
// OpenBao / HashiCorp Vault PKI secrets engine. cnds never deploys OpenBao — it references one and
// signs CSRs through its PKI API (ADCS-replacement spike). A CES "template name" maps to a
// PKI role.
package openbao

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Exonical/go-ces/backend"

	"github.com/cloudnative-ds/cnds/internal/pkinit"
)

// Config references an existing OpenBao/Vault PKI engine.
type Config struct {
	Addr  string // base URL, e.g. http://openbao-internal.openbao.svc:8200
	Token string // static Vault token with capability `update` on <Mount>/sign/<role>
	// TokenFn, when set, supplies the token per request instead of the static Token — used by the Kubernetes
	// auth source, which logs in with the pod's ServiceAccount JWT and returns a short-lived token it renews
	// (no long-lived token at rest). Takes precedence over Token.
	TokenFn       func(context.Context) (string, error)
	Mount         string            // PKI mount path, e.g. "pki-samba-poc"
	SignPath      string            // sign endpoint verb: "sign" (default) or "cel/sign" (CEL roles add the cert-template extension)
	TemplateRoles map[string]string // CES template name -> PKI role (from SambaCertEnrollment.spec.templates)
	TemplateKinds map[string]string // CES template name -> scope ("user"/"machine"); "user" names the cert as a user (CN + UPN SAN) instead of a machine (CN + DNS SAN)
	DefaultRole   string            // role used when the template is empty / unmapped
	TLS           *tls.Config       // for an https Addr (nil = default)
	HTTP          *http.Client      // override (tests); nil builds one from TLS
	// LogEnrollments logs one line per SUCCESSFUL enrollment (template/role/CN). Off by default (Q-16): the
	// CN of every issued certificate is not written at the default level — turn it on for debugging. A DENIED
	// enrollment is always logged regardless, as a security event.
	LogEnrollments bool
}

// Signer issues certificates by delegating CSRs to OpenBao's PKI sign endpoint.
type Signer struct {
	cfg Config
	hc  *http.Client
}

// NewSigner builds a Signer. It does not contact OpenBao.
func NewSigner(cfg Config) *Signer {
	hc := cfg.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg.TLS}}
	}
	return &Signer{cfg: cfg, hc: hc}
}

// derTLV wraps body in an ASN.1 DER TLV with the given tag and a definite length (short or long form).
func derTLV(tag byte, body []byte) []byte {
	var lenB []byte
	if n := len(body); n < 0x80 {
		lenB = []byte{byte(n)}
	} else {
		var b []byte
		for ; n > 0; n >>= 8 {
			b = append([]byte{byte(n & 0xff)}, b...)
		}
		lenB = append([]byte{byte(0x80 | len(b))}, b...)
	}
	return append(append([]byte{tag}, lenB...), body...)
}

// upnSANDER builds the DER of a subjectAltName value carrying one Microsoft UPN otherName
// (szOID_NT_PRINCIPAL_NAME 1.3.6.1.4.1.311.20.2.3): GeneralNames ::= SEQUENCE { [0] { OID, [0] UTF8String } }.
// The UPN comes from the authenticated directory identity, never the CSR. Hand-rolled to avoid a dependency.
func upnSANDER(upn string) []byte {
	oid := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03}
	val := derTLV(0xa0, derTLV(0x0c, []byte(upn))) // [0] EXPLICIT UTF8String(upn)
	otherBody := append(append([]byte{}, oid...), val...)
	return derTLV(0x30, derTLV(0xa0, otherBody)) // SEQUENCE { otherName [0] { OID, value } }
}

// smimeSANDER builds the DER of a subjectAltName carrying BOTH a Microsoft UPN otherName (as upnSANDER) and
// an rfc822Name (the email): GeneralNames ::= SEQUENCE { [0]otherName{UPN}, [1]IA5String email }. The rfc822
// name is what Outlook/Windows match to the account's SMTP address for S/MIME, so it must equal the user's
// mail; the UPN is kept so the same cert still identifies the directory principal. Both come from the
// Kerberos-authenticated identity, never the CSR.
func smimeSANDER(upn, email string) []byte {
	oid := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03}
	val := derTLV(0xa0, derTLV(0x0c, []byte(upn))) // [0] EXPLICIT UTF8String(upn)
	otherBody := append(append([]byte{}, oid...), val...)
	otherName := derTLV(0xa0, otherBody)  // [0] otherName { OID, value }
	rfc822 := derTLV(0x81, []byte(email)) // [1] IA5String rfc822Name (context-specific, primitive)
	return derTLV(0x30, append(otherName, rfc822...))
}

// templateFromCSR recovers the requested template when the WSTEP AdditionalContext omits it — Windows
// (Get-Certificate / autoenroll) carries it in the CSR instead: szOID_ENROLL_CERTTYPE_EXTENSION (311.20.2)
// holds the template's name as a BMPString, and szOID_CERTIFICATE_TEMPLATE (311.21.7) holds its OID. Returns
// a configured template name, or "".
func (s *Signer) templateFromCSR(csr *x509.CertificateRequest) string {
	for _, e := range csr.Extensions {
		switch e.Id.String() {
		case "1.3.6.1.4.1.311.20.2": // template display name (BMPString)
			if n := bmpString(e.Value); n != "" {
				if _, ok := s.cfg.TemplateRoles[n]; ok {
					return n
				}
			}
		case "1.3.6.1.4.1.311.21.7": // CertificateTemplate: SEQUENCE { templateID OID, major, minor? }
			var v struct {
				ID           asn1.ObjectIdentifier
				Major, Minor int `asn1:"optional"`
			}
			if _, err := asn1.Unmarshal(e.Value, &v); err == nil {
				for name := range s.cfg.TemplateRoles {
					if TemplateOID(name) == v.ID.String() {
						return name
					}
				}
			}
		}
	}
	return ""
}

// bmpString decodes an ASN.1 BMPString (UTF-16BE) TLV; template names are ASCII in practice.
func bmpString(der []byte) string {
	if len(der) < 2 || der[0] != 0x1e {
		return ""
	}
	b := der[2:]
	if n := int(der[1]); n >= 0 && n <= len(b) {
		b = b[:n]
	}
	var sb strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		sb.WriteRune(rune(uint16(b[i])<<8 | uint16(b[i+1])))
	}
	return sb.String()
}

// checkScope refuses a template whose scope does not match the authenticated principal's account type: a
// user-scope template requires a user principal, a machine-scope template a machine account (sAMAccountName
// ending in '$'). An empty/unknown scope (the operator DefaultRole path) imposes no binding. An explicitly
// scoped template with no authenticated identity is refused (SPNEGO already gates the endpoint; this is
// defence in depth). This is the core of S-01.
func checkScope(kind string, id Identity, haveID bool) error {
	switch kind {
	case "user", "logon", "logonsid", "smime":
		if !haveID || id.IsMachine {
			return fmt.Errorf("user-scope template requires a user principal (machine or unauthenticated refused)")
		}
	case "machine":
		if !haveID || !id.IsMachine {
			return fmt.Errorf("machine-scope template requires a machine account")
		}
	}
	return nil
}

// Enroll signs the CSR against the PKI role named by templateName (falling back to DefaultRole).
func (s *Signer) Enroll(ctx context.Context, csr *x509.CertificateRequest, templateName string) (*backend.EnrollmentResult, error) {
	// Windows often omits the template from the WSTEP AdditionalContext and carries it in the CSR instead;
	// recover it so the PKI role and the user/machine scope resolve correctly (else it falls to DefaultRole).
	if _, ok := s.cfg.TemplateRoles[templateName]; !ok {
		if t := s.templateFromCSR(csr); t != "" {
			templateName = t
		}
	}
	// The PKI role comes from the operator's template->role mapping, or the operator-set DefaultRole — never
	// from the client-supplied template name (S-01: letting a client name the PKI role lets it reach any role
	// its SPNEGO identity is unrelated to).
	role := s.cfg.TemplateRoles[templateName]
	if role == "" {
		role = s.cfg.DefaultRole
	}
	if role == "" {
		return nil, fmt.Errorf("openbao: no PKI role for template %q (unmapped and no DefaultRole)", templateName)
	}
	// Bind the template scope to the authenticated principal's account type: a machine account must not get a
	// user certificate (CN + UPN SAN → a logon identity), nor a user a machine certificate (S-01).
	id0, haveID0 := identityFromContext(ctx)
	if err := checkScope(s.cfg.TemplateKinds[templateName], id0, haveID0); err != nil {
		return nil, fmt.Errorf("openbao: template %q: %w", templateName, err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
	// Subject identity: the CSR is subjectless by design (no ENROLLEE_SUPPLIES_SUBJECT), so the CA supplies
	// the name from the Kerberos-authenticated identity — never from the (attacker-controlled) CSR.
	cn := csr.Subject.CommonName
	body := map[string]string{"csr": string(csrPEM), "format": "pem"}
	if id, ok := identityFromContext(ctx); ok && (s.cfg.TemplateKinds[templateName] == "user" || s.cfg.TemplateKinds[templateName] == "logon" || s.cfg.TemplateKinds[templateName] == "logonsid" || s.cfg.TemplateKinds[templateName] == "smime") {
		// User-scope template: CN = sAMAccountName, SAN built here and passed as a base64 DER that the CEL role
		// places as the subjectAltName. No DNS SAN for a user.
		cn = id.Name
		if s.cfg.TemplateKinds[templateName] == "smime" {
			// S/MIME: the SAN carries the rfc822 email (what Outlook matches to the account's SMTP address)
			// alongside the UPN. The email is derived as sAMAccountName@<realm lowercased>, which equals the
			// user's mail under the CNDS convention (SambaUser.spec.mail = sAMAccountName@domain). A future
			// enhancement could read the AD mail attribute for users whose mail differs from that convention.
			email := id.Name + "@" + strings.ToLower(id.Realm)
			body["san_der_b64"] = base64.StdEncoding.EncodeToString(smimeSANDER(id.Name+"@"+id.Realm, email))
		} else {
			body["san_der_b64"] = base64.StdEncoding.EncodeToString(upnSANDER(id.Name + "@" + id.Realm))
		}
		if s.cfg.TemplateKinds[templateName] == "logonsid" {
			// Strong mapping (KB5014754): stamp the caller's SID (from the validated PAC) as the
			// szOID-NTDS-CA-SECURITY-EXT extension, or the KDC later refuses the logon. The CA must not guess
			// the SID, so refuse rather than issue an unbound logon cert.
			if id.SID == "" {
				return nil, fmt.Errorf("openbao: logonsid template %q requires the caller's PAC SID, but none was present (Kerberos auth with a PAC is required)", templateName)
			}
			sidDER, serr := pkinit.SIDExtensionDER(id.SID)
			if serr != nil {
				return nil, fmt.Errorf("openbao: build SID extension: %w", serr)
			}
			body["sid_der_b64"] = base64.StdEncoding.EncodeToString(sidDER)
		}
	} else if mn := machineNameFromContext(ctx); mn != "" {
		// Machine-scope (default): CN + DNS SAN from the authenticated machine FQDN.
		cn = mn
		body["alt_names"] = mn
	}
	body["common_name"] = cn
	_, haveID := identityFromContext(ctx)
	if s.cfg.LogEnrollments {
		log.Printf("ces enroll: template=%q role=%q kind=%q cn=%q san=%v haveID=%v", templateName, role, s.cfg.TemplateKinds[templateName], cn, body["san_der_b64"] != "", haveID)
	}
	reqBody, _ := json.Marshal(body)
	signPath := s.cfg.SignPath
	if signPath == "" {
		signPath = "sign"
	}
	url := strings.TrimRight(s.cfg.Addr, "/") + "/v1/" + s.cfg.Mount + "/" + signPath + "/" + role
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	tok := s.cfg.Token
	if s.cfg.TokenFn != nil {
		if tok, err = s.cfg.TokenFn(ctx); err != nil {
			return nil, fmt.Errorf("openbao: obtain token: %w", err)
		}
	}
	httpReq.Header.Set("X-Vault-Token", tok)
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := s.hc.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("openbao: sign request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		// Surface the rejection: the CES protocol only carries a bare "Denied", so without this the real
		// OpenBao reason (role policy, allowed_domains, SAN) is invisible to the operator.
		log.Printf("ces enroll DENIED: openbao sign role=%q cn=%q alt=%q san=%v (csr-cn=%q) -> %d %s",
			role, cn, body["alt_names"], body["san_der_b64"] != "", csr.Subject.CommonName, resp.StatusCode, strings.TrimSpace(string(raw)))
		return &backend.EnrollmentResult{Status: backend.Rejected, Message: fmt.Sprintf("openbao sign %d: %s", resp.StatusCode, string(raw))}, nil
	}
	var out struct {
		Data struct {
			Certificate string `json:"certificate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("openbao: decode sign response: %w", err)
	}
	block, _ := pem.Decode([]byte(out.Data.Certificate))
	if block == nil {
		return nil, fmt.Errorf("openbao: no certificate in sign response")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("openbao: parse issued certificate: %w", err)
	}
	// Logon certificates are Tier-0 credentials (PKINIT). Always log their issuance as a security event (even
	// with LogEnrollments off), keyed by serial, as the legitimate-flow record. A SIEM correlates it against
	// the OpenBao audit log: a cel/sign/<logon role> signature with NO matching line here means the signing
	// token was used DIRECTLY, bypassing this server — i.e. a forged logon cert (detection for CES-HARDENING #4).
	if k := s.cfg.TemplateKinds[templateName]; k == "logon" || k == "logonsid" {
		log.Printf("ces SECURITY issued-logon-cert cn=%q role=%q serial=%x via=ces (correlate with OpenBao audit; a logon signature without a matching line = direct token use, bypass)", cn, role, cert.SerialNumber)
	}
	return &backend.EnrollmentResult{Status: backend.Issued, Certificate: cert, CertificateRaw: block.Bytes}, nil
}

// Poll is unused: OpenBao issues synchronously.
func (s *Signer) Poll(context.Context, string) (*backend.EnrollmentResult, error) {
	return &backend.EnrollmentResult{Status: backend.Rejected, Message: "openbao issues synchronously; no pending requests"}, nil
}

// Renew re-signs: OpenBao has no distinct renew for a bare CSR.
func (s *Signer) Renew(ctx context.Context, _ *x509.Certificate, csr *x509.CertificateRequest) (*backend.EnrollmentResult, error) {
	return s.Enroll(ctx, csr, "")
}

// FetchCA fetches a PKI engine's CA certificate (DER) from OpenBao/Vault. The cert/ca endpoint is public
// (unauthenticated), so no token is needed — the operator uses this to publish the CA without reading the
// enrollment token Secret.
func FetchCA(ctx context.Context, addr, mount string, hc *http.Client) ([]byte, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	url := strings.TrimRight(addr, "/") + "/v1/" + mount + "/cert/ca"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("openbao cert/ca: read body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("openbao cert/ca: %s", resp.Status)
	}
	var out struct {
		Data struct {
			Certificate string `json:"certificate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(out.Data.Certificate))
	if block == nil {
		return nil, fmt.Errorf("openbao: no CA certificate at %s", url)
	}
	return block.Bytes, nil
}

// CACertificate fetches the PKI engine's CA certificate (DER), for the CEP policy and client trust.
func (s *Signer) CACertificate(ctx context.Context) ([]byte, error) {
	url := strings.TrimRight(s.cfg.Addr, "/") + "/v1/" + s.cfg.Mount + "/cert/ca"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := s.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		Data struct {
			Certificate string `json:"certificate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(out.Data.Certificate))
	if block == nil {
		return nil, fmt.Errorf("openbao: no CA certificate")
	}
	return block.Bytes, nil
}
