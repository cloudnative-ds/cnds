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
)

// TestEnrollScopeLogonThroughHandler drives the REAL go-ces CES handler + our OpenBao signer with a fake
// OpenBao behind it, and proves S-01 for the logon template end to end (not just checkScope): a MACHINE
// principal asking for the logon template is refused AND no signing request ever reaches OpenBao; a USER
// asking for it is signed. No token or cluster needed, so this lives in the permanent suite.
func TestEnrollScopeLogonThroughHandler(t *testing.T) {
	// A self-signed cert the fake OpenBao returns when (and only when) a sign request gets through.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	certDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issued"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issued"}}, &key.PublicKey, key)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	var signCalls int
	bao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/cel/sign/") {
			signCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"certificate": certPEM}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer bao.Close()

	const tmpl = "LogonTmpl"
	signer := NewSigner(Config{
		Addr: bao.URL, Token: "t", Mount: "pki", SignPath: "cel/sign",
		TemplateRoles: map[string]string{tmpl: "logon-role"},
		TemplateKinds: map[string]string{tmpl: "logon"},
	})
	handler := ces.NewHandler(signer)

	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored"}}, key)
	rst := func() string {
		return `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512" xmlns:ac="http://schemas.xmlsoap.org/ws/2006/12/authorization"><s:Header><a:Action>http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RST/wstep</a:Action><a:MessageID>urn:uuid:2</a:MessageID></s:Header><s:Body><wst:RequestSecurityToken><wst:TokenType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/PKCS7</wst:TokenType><wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType><wsse:BinarySecurityToken ValueType="http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10" EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary">` + base64.StdEncoding.EncodeToString(csrDER) + `</wsse:BinarySecurityToken><ac:AdditionalContext><ac:ContextItem Name="CertificateTemplateName"><ac:Value>` + tmpl + `</ac:Value></ac:ContextItem></ac:AdditionalContext></wst:RequestSecurityToken></s:Body></s:Envelope>`
	}

	serve := func(id Identity) (body string) {
		req := httptest.NewRequest(http.MethodPost, "/CES", strings.NewReader(rst()))
		req.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
		req = req.WithContext(WithIdentity(req.Context(), id))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Body.String()
	}

	t.Run("machine principal is refused and never reaches OpenBao (S-01)", func(t *testing.T) {
		before := signCalls
		out := serve(Identity{Name: "win-x", Realm: "corp", IsMachine: true})
		if signCalls != before {
			t.Fatalf("a sign request reached OpenBao for a machine on the logon template (S-01 breach): %d call(s)", signCalls-before)
		}
		if strings.Contains(out, "Issued") {
			t.Fatalf("machine got an Issued logon certificate (S-01 breach):\n%s", out[:min(len(out), 400)])
		}
	})

	t.Run("user principal is accepted and signed", func(t *testing.T) {
		before := signCalls
		out := serve(Identity{Name: "alice", Realm: "corp", IsMachine: false})
		if signCalls != before+1 {
			t.Fatalf("user on the logon template did not reach the signer exactly once: %d call(s)", signCalls-before)
		}
		if !strings.Contains(out, "Issued") {
			t.Fatalf("user enrollment not Issued:\n%s", out[:min(len(out), 400)])
		}
	})
}
