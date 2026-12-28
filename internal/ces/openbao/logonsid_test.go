package openbao

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Exonical/go-ces/pkg/ces"

	"github.com/cloudnative-ds/cnds/internal/pkinit"
)

// TestEnrollLogonSIDStampsPACSID drives the real CES handler + signer against a fake OpenBao and proves the
// logonsid template behaviour: a user with a PAC SID gets that SID stamped as the szOID-NTDS-CA-SECURITY-EXT
// extension (strong mapping, KB5014754), and a user whose ticket carried no SID is refused rather than issued
// a logon certificate the KDC could never bind to an account.
func TestEnrollLogonSIDStampsPACSID(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	self := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issued"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certDER, _ := x509.CreateCertificate(rand.Reader, self, self, &key.PublicKey, key)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	var signCalls int
	var lastBody map[string]string
	bao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/cel/sign/") {
			signCalls++
			lastBody = map[string]string{}
			_ = json.NewDecoder(r.Body).Decode(&lastBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"certificate": certPEM}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer bao.Close()

	const tmpl = "LogonSIDTmpl"
	signer := NewSigner(Config{
		Addr: bao.URL, Token: "t", Mount: "pki", SignPath: "cel/sign",
		TemplateRoles: map[string]string{tmpl: "logonsid-role"},
		TemplateKinds: map[string]string{tmpl: "logonsid"},
	})
	handler := ces.NewHandler(signer)

	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored"}}, key)
	rst := `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512" xmlns:ac="http://schemas.xmlsoap.org/ws/2006/12/authorization"><s:Header><a:Action>http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RST/wstep</a:Action><a:MessageID>urn:uuid:3</a:MessageID></s:Header><s:Body><wst:RequestSecurityToken><wst:TokenType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/PKCS7</wst:TokenType><wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType><wsse:BinarySecurityToken ValueType="http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10" EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary">` + base64.StdEncoding.EncodeToString(csrDER) + `</wsse:BinarySecurityToken><ac:AdditionalContext><ac:ContextItem Name="CertificateTemplateName"><ac:Value>` + tmpl + `</ac:Value></ac:ContextItem></ac:AdditionalContext></wst:RequestSecurityToken></s:Body></s:Envelope>`

	serve := func(id Identity) {
		req := httptest.NewRequest(http.MethodPost, "/CES", strings.NewReader(rst))
		req.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
		req = req.WithContext(WithIdentity(req.Context(), id))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}

	const sid = "S-1-5-21-1635693635-1226185922-2575071892-1607"

	t.Run("PAC SID is stamped as the NTDS CA security extension", func(t *testing.T) {
		before := signCalls
		serve(Identity{Name: "certtest", Realm: "corp", IsMachine: false, SID: sid})
		if signCalls != before+1 {
			t.Fatalf("logonsid enrollment did not reach the signer exactly once: %d", signCalls-before)
		}
		raw := lastBody["sid_der_b64"]
		if raw == "" {
			t.Fatal("no sid_der_b64 in the sign request (strong mapping not stamped)")
		}
		want, err := pkinit.SIDExtensionDER(sid)
		if err != nil {
			t.Fatal(err)
		}
		if base64.StdEncoding.EncodeToString(want) != raw {
			t.Errorf("sid_der_b64 does not equal pkinit.SIDExtensionDER(%q)", sid)
		}
		der, _ := base64.StdEncoding.DecodeString(raw)
		if !strings.Contains(string(der), sid) {
			t.Errorf("the SID extension does not carry %q", sid)
		}
	})

	t.Run("a user without a PAC SID is refused, never issued an unbound logon cert", func(t *testing.T) {
		before := signCalls
		serve(Identity{Name: "certtest", Realm: "corp", IsMachine: false})
		if signCalls != before {
			t.Fatalf("logonsid without a SID still reached the signer (%d call): an unbound cert could be issued", signCalls-before)
		}
	})
}
