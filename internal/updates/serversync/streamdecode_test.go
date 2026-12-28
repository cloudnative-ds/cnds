package serversync

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"strings"
	"testing"
)

// gzipB64 gzips s and base64-encodes it, as GetUpdateData delivers XmlUpdateBlobCompressed.
func gzipB64(s string) string {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(s))
	_ = zw.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// TestDecodeUpdateDataStream proves the streaming decoder: one callback per update AS it is read, blobs
// decompressed, and the file URLs (which the server emits AFTER the updates) collected and returned — without
// buffering the whole batch. The second update is gzip+base64 to exercise the compressed path.
func TestDecodeUpdateDataStream(t *testing.T) {
	body := `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<GetUpdateDataResponse><GetUpdateDataResult>
  <updates>
    <ServerSyncUpdateData>
      <Id><UpdateID>11111111-1111-1111-1111-111111111111</UpdateID><RevisionNumber>7</RevisionNumber></Id>
      <XmlUpdateBlob>UPDATE-ONE-XML</XmlUpdateBlob>
    </ServerSyncUpdateData>
    <ServerSyncUpdateData>
      <Id><UpdateID>22222222-2222-2222-2222-222222222222</UpdateID><RevisionNumber>9</RevisionNumber></Id>
      <XmlUpdateBlobCompressed>` + gzipB64("UPDATE-TWO-XML") + `</XmlUpdateBlobCompressed>
    </ServerSyncUpdateData>
  </updates>
  <fileUrls>
    <ServerSyncUrlData><FileDigest>ZGlnZXN0</FileDigest><MUUrl>http://cdn/one.cab</MUUrl></ServerSyncUrlData>
  </fileUrls>
</GetUpdateDataResult></GetUpdateDataResponse>
</s:Body></s:Envelope>`

	var seen []UpdateMeta
	urls, err := decodeUpdateDataStream(strings.NewReader(body), func(m UpdateMeta) error {
		seen = append(seen, m)
		return nil
	})
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(seen) != 2 {
		t.Fatalf("expected 2 updates streamed, got %d", len(seen))
	}
	if seen[0].ID != "11111111-1111-1111-1111-111111111111" || seen[0].RevisionNumber != 7 || seen[0].XML != "UPDATE-ONE-XML" {
		t.Errorf("update 1 wrong: %+v", seen[0])
	}
	if seen[1].ID != "22222222-2222-2222-2222-222222222222" || seen[1].XML != "UPDATE-TWO-XML" {
		t.Errorf("update 2 (compressed) wrong: %+v", seen[1])
	}
	// URLs come AFTER the updates in the response and are still collected and returned.
	if len(urls) != 1 || urls[0].MUUrl != "http://cdn/one.cab" || urls[0].DigestB64 != "ZGlnZXN0" {
		t.Fatalf("file URLs not collected: %+v", urls)
	}
}

// TestDecodeUpdateDataStreamCallbackError surfaces a callback error (and stops).
func TestDecodeUpdateDataStreamCallbackError(t *testing.T) {
	body := `<Envelope><Body><updates>
<ServerSyncUpdateData><Id><UpdateID>x</UpdateID></Id><XmlUpdateBlob>A</XmlUpdateBlob></ServerSyncUpdateData>
</updates></Body></Envelope>`
	_, err := decodeUpdateDataStream(strings.NewReader(body), func(UpdateMeta) error {
		return errTest
	})
	if err == nil {
		t.Fatal("expected the callback error to propagate")
	}
}

var errTest = &decodeTestErr{}

type decodeTestErr struct{}

func (*decodeTestErr) Error() string { return "boom" }
