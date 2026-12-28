package directory

import (
	"encoding/hex"
	"net"
	"strings"
	"testing"
)

// Reference blobs captured from a live DC's dnsRecord attribute (ldbsearch + base64 -d). The encoder must
// reproduce them byte-for-byte. The A reference is shown with dwTimeStamp zeroed (we always write static
// records; the on-wire sample had a non-zero timestamp because net had registered it dynamically).
func hexb(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func TestEncodeSRV(t *testing.T) {
	// priority/weight/port are big-endian: prio=00 00, weight(100)=00 64, port(88)=00 58.
	want := hexb(t, "24 00 21 00 05 f0 00 00 6e 00 00 00 00 00 03 84 00 00 00 00 00 00 00 00 "+
		"00 00 00 64 00 58 1c 04 0a 72 65 73 74 6f 72 65 64 2d 30 03 65 32 65 07 65 78 61 6d 70 6c 65 03 6f 72 67 00")
	got := EncodeSRV(0, 100, 88, "restored-0.e2e.example.org", 110, 900)
	if !eq(got, want) {
		t.Fatalf("SRV\n got=%x\nwant=%x", got, want)
	}
}

func TestEncodeA(t *testing.T) {
	want := hexb(t, "04 00 01 00 05 f0 00 00 6e 00 00 00 00 00 03 84 00 00 00 00 00 00 00 00 0a 14 01 c8")
	got := EncodeA(net.ParseIP("10.20.1.200"), 110, 900)
	if !eq(got, want) {
		t.Fatalf("A\n got=%x\nwant=%x", got, want)
	}
}

func TestEncodeNS(t *testing.T) {
	want := hexb(t, "1e 00 02 00 05 f0 00 00 6e 00 00 00 00 00 03 84 00 00 00 00 00 00 00 00 "+
		"1c 04 0a 72 65 73 74 6f 72 65 64 2d 30 03 65 32 65 07 65 78 61 6d 70 6c 65 03 6f 72 67 00")
	got := EncodeNS("restored-0.e2e.example.org", 110, 900)
	if !eq(got, want) {
		t.Fatalf("NS\n got=%x\nwant=%x", got, want)
	}
}

func TestEncodeSOA(t *testing.T) {
	want := hexb(t, "50 00 06 00 05 f0 00 00 6e 00 00 00 00 00 0e 10 00 00 00 00 00 00 00 00 "+
		"00 00 00 0f 00 00 03 84 00 00 02 58 00 01 51 80 00 00 0e 10 "+
		"1c 04 0a 72 65 73 74 6f 72 65 64 2d 30 03 65 32 65 07 65 78 61 6d 70 6c 65 03 6f 72 67 00 "+
		"1c 04 0a 68 6f 73 74 6d 61 73 74 65 72 03 65 32 65 07 65 78 61 6d 70 6c 65 03 6f 72 67 00")
	got := EncodeSOA("restored-0.e2e.example.org", "hostmaster.e2e.example.org", 15, 900, 600, 86400, 3600, 110, 3600)
	if !eq(got, want) {
		t.Fatalf("SOA\n got=%x\nwant=%x", got, want)
	}
}

func TestEncodeNameCounted(t *testing.T) {
	// "restored-0.e2e.example.org" -> cchLen=0x1c (28), labelCount=4, length-prefixed labels, trailing 0.
	got := encodeName("restored-0.e2e.example.org")
	want := hexb(t, "1c 04 0a 72 65 73 74 6f 72 65 64 2d 30 03 65 32 65 07 65 78 61 6d 70 6c 65 03 6f 72 67 00")
	if !eq(got, want) {
		t.Fatalf("name\n got=%x\nwant=%x", got, want)
	}
}

func TestEncodeCNAME(t *testing.T) {
	// same shape as NS, wType=5 (0x05).
	want := hexb(t, "1e 00 05 00 05 f0 00 00 6e 00 00 00 00 00 03 84 00 00 00 00 00 00 00 00 "+
		"1c 04 0a 72 65 73 74 6f 72 65 64 2d 30 03 65 32 65 07 65 78 61 6d 70 6c 65 03 6f 72 67 00")
	got := EncodeCNAME("restored-0.e2e.example.org", 110, 900)
	if !eq(got, want) {
		t.Fatalf("CNAME\n got=%x\nwant=%x", got, want)
	}
}

func TestRecordTarget(t *testing.T) {
	srv := EncodeSRV(0, 100, 389, "restoretmp-0.e2e.example.org", 1, 900)
	if wt, tgt := RecordTarget(srv); wt != 0x21 || tgt != "restoretmp-0.e2e.example.org" {
		t.Fatalf("SRV target: wt=%#x tgt=%q", wt, tgt)
	}
	cn := EncodeCNAME("dc-0.e2e.example.org", 1, 900)
	if wt, tgt := RecordTarget(cn); wt != 0x05 || tgt != "dc-0.e2e.example.org" {
		t.Fatalf("CNAME target: wt=%#x tgt=%q", wt, tgt)
	}
	a := EncodeA(net.ParseIP("10.0.0.1"), 1, 900)
	if wt, tgt := RecordTarget(a); wt != 0x01 || tgt != "" {
		t.Fatalf("A target: wt=%#x tgt=%q", wt, tgt)
	}
}

func TestGUIDString(t *testing.T) {
	// objectGUID bytes (first three groups little-endian, last two big-endian) -> MS dashed form.
	raw := hexb(t, "21 4f 2d 69 f1 7d eb 4d 92 80 5b 62 f7 c2 50 31")
	if got := GUIDString(raw); got != "692d4f21-7df1-4deb-9280-5b62f7c25031" {
		t.Fatalf("GUIDString = %q", got)
	}
}

func eq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
