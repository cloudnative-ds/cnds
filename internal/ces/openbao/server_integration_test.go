package openbao

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Exonical/go-ces/pkg/cep"
	"github.com/Exonical/go-ces/pkg/ces"
)

// TestServerEnrollEndToEnd wires go-ces's CEP+CES handlers with our OpenBao backend (as ces-server does)
// and drives a full policy-discovery + enrollment over HTTP, proving the ADCS-replacement chain
// CEP/CES -> OpenBao under Linux. Gated on BAO_ADDR/BAO_TOKEN/BAO_MOUNT.
func TestServerEnrollEndToEnd(t *testing.T) {
	addr, tok, mount := os.Getenv("BAO_ADDR"), os.Getenv("BAO_TOKEN"), os.Getenv("BAO_MOUNT")
	if addr == "" || tok == "" || mount == "" {
		t.Skip("set BAO_ADDR/BAO_TOKEN/BAO_MOUNT to run the OpenBao end-to-end test")
	}
	role := os.Getenv("BAO_ROLE")
	if role == "" {
		role = "server"
	}
	signer := NewSigner(Config{Addr: addr, Token: tok, Mount: mount, DefaultRole: role})
	policy := NewPolicyProvider(PolicyConfig{Templates: []Template{{Name: role, PolicyID: "{11111111-1111-1111-1111-111111111111}"}}, CAName: "cnds PoC CA"}, signer)

	mux := http.NewServeMux()
	mux.Handle("/CEP", cep.NewHandler(policy))
	mux.Handle("/CES", ces.NewHandler(signer))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	post := func(path, body string) string {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		resp, err := http.DefaultClient.Do(req.WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	// CEP: policy discovery must advertise our template.
	cepReq := `<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing"><s:Header><a:Action>http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPolicies</a:Action><a:MessageID>urn:uuid:1</a:MessageID></s:Header><s:Body><GetPolicies xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy"><client><lastUpdate xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/><preferredLanguage xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/></client><requestFilter xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/></GetPolicies></s:Body></s:Envelope>`
	if out := post("/CEP", cepReq); !strings.Contains(out, "GetPoliciesResponse") {
		t.Fatalf("CEP did not return a policy response:\n%s", out[:min(len(out), 400)])
	}

	// CES: enroll a freshly generated CSR for template `role`.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "poc-e2e.cnds.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrB64 := base64.StdEncoding.EncodeToString(csrDER)
	rst := `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512" xmlns:ac="http://schemas.xmlsoap.org/ws/2006/12/authorization"><s:Header><a:Action>http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RST/wstep</a:Action><a:MessageID>urn:uuid:2</a:MessageID></s:Header><s:Body><wst:RequestSecurityToken><wst:TokenType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/PKCS7</wst:TokenType><wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType><wsse:BinarySecurityToken ValueType="http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10" EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary">` + csrB64 + `</wsse:BinarySecurityToken><ac:AdditionalContext><ac:ContextItem Name="CertificateTemplateName"><ac:Value>` + role + `</ac:Value></ac:ContextItem></ac:AdditionalContext></wst:RequestSecurityToken></s:Body></s:Envelope>`

	out := post("/CES", rst)
	clip := out
	if len(clip) > 600 {
		clip = clip[:600]
	}
	if strings.Contains(out, "Fault") {
		t.Fatalf("CES returned a fault:\n%s", clip)
	}
	// The MS-WSTEP RSTR is wrapped in a SOAP envelope; assert on its content (an issued cert disposition
	// plus a BinarySecurityToken carrying the PKCS7/cert).
	if !strings.Contains(out, "RequestSecurityTokenResponseCollection") {
		t.Fatalf("no RSTR collection in CES response:\n%s", clip)
	}
	if !strings.Contains(out, "Issued") {
		t.Fatalf("enrollment not Issued:\n%s", clip)
	}
	if !strings.Contains(out, "BinarySecurityToken") {
		t.Fatalf("issued response has no security token:\n%s", clip)
	}
	t.Log("CEP policy + CES enrollment through go-ces -> OpenBao succeeded (Issued)")
}
