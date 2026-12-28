package updates

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestSOAPBodyLimit locks W-01: the unauthenticated, client-facing MS-WUSP SOAP endpoint caps the request
// body at maxSOAPBody and answers 413 for anything larger — before reading it all into memory — so a network
// client cannot DoS the server with an unbounded body. A body under the cap is NOT rejected by the limit.
func TestSOAPBodyLimit(t *testing.T) {
	// The size guard runs at the top of soap(), before any store access, so a zero-value Server exercises it.
	s := &Server{}
	ts := httptest.NewServer(http.HandlerFunc(s.soap))
	defer ts.Close()
	url := ts.URL + "/ClientWebService/client.asmx"

	// Over the cap → 413, whatever the content.
	big := bytes.Repeat([]byte("A"), maxSOAPBody+1<<10)
	resp, err := http.Post(url, "text/xml", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized SOAP body: got %d, want 413", resp.StatusCode)
	}

	// Under the cap → not rejected by the size guard (here 500 "unhandled", since no SOAPAction is set — the
	// point is only that it is NOT the 413 from the guard).
	small := bytes.Repeat([]byte("A"), 1<<20)
	resp2, err := http.Post(url, "text/xml", bytes.NewReader(small))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode == http.StatusRequestEntityTooLarge {
		t.Fatal("under-cap SOAP body wrongly rejected with 413")
	}
}
