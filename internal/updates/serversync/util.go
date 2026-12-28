package serversync

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
)

// decompressBlob base64-decodes an XmlUpdateBlobCompressed and decompresses it by sniffing the magic: a CAB
// (MSCF) folder is MSZIP-decompressed, a gzip stream is gunzipped, anything else is assumed to be the plain XML.
func decompressBlob(s string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return "", err
	}
	switch {
	case len(raw) >= 4 && string(raw[:4]) == "MSCF":
		return cabDecompress(raw)
	case len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b:
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return "", err
		}
		defer func() { _ = zr.Close() }()
		out, err := io.ReadAll(zr) // #nosec G110 -- bounded MS update metadata from a trusted/verified mirror
		return string(out), err
	default:
		return string(raw), nil // already plain XML
	}
}

// newGUID returns a random RFC-4122 v4 GUID. The upstream expects the account identifier as a GUID (any value
// is allowed; a non-GUID string is rejected with InvalidParameters).
func newGUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

var xmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")

func xmlEscape(s string) string { return xmlEscaper.Replace(s) }

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// writeIDAndDeltas emits a ServerSyncFilter IdAndDelta array member (Categories/Classifications). Each id is a
// category/classification revision id; Delta=false requests the full set under it. Empty emits nothing (which,
// with GetConfig=true, asks the upstream for the whole category catalog).
func writeIDAndDeltas(sb *strings.Builder, name string, ids []string) {
	if len(ids) == 0 {
		return
	}
	sb.WriteString("<" + name + ">")
	for _, id := range ids {
		// IdAndDelta: Id (Guid) then Delta (Order=1); Delta=false = full set under this category.
		sb.WriteString(`<IdAndDelta><Id>` + xmlEscape(id) + `</Id><Delta>false</Delta></IdAndDelta>`)
	}
	sb.WriteString("</" + name + ">")
}
