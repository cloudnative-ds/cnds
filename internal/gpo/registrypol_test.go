package gpo

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

// DecodeRegistryPol is the inverse of EncodeRegistryPol: decoding then re-encoding must be byte-stable, and
// values must come back in the shapes the encoder accepts (so an unmanaged GPO's Registry.pol round-trips to
// policy.json for lossless import).
func TestDecodeRegistryPol(t *testing.T) {
	in := []Entry{
		{Key: `Software\Policies\X`, ValueName: "S", Class: "MACHINE", Type: "REG_SZ", Data: "hello"},
		{Key: `Software\Policies\X`, ValueName: "D", Class: "MACHINE", Type: "REG_DWORD", Data: float64(5)},
		{Key: `Software\Policies\Y`, ValueName: "M", Class: "MACHINE", Type: "REG_MULTI_SZ", Data: []any{"a", "b"}},
	}
	enc, err := EncodeRegistryPol(in, "MACHINE")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecodeRegistryPol(enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(dec) != 3 {
		t.Fatalf("decoded %d entries, want 3", len(dec))
	}
	if dec[0].ValueName != "S" || dec[0].Data != "hello" {
		t.Errorf("REG_SZ: %+v", dec[0])
	}
	if dec[1].Type != "REG_DWORD" || dec[1].Data != int64(5) {
		t.Errorf("REG_DWORD: %+v (data %T)", dec[1], dec[1].Data)
	}
	if dec[2].Type != "REG_MULTI_SZ" || !reflect.DeepEqual(dec[2].Data, []any{"a", "b"}) {
		t.Errorf("REG_MULTI_SZ: %+v", dec[2])
	}
	// Re-encoding the decoded entries reproduces the original bytes exactly (stable round-trip).
	enc2, err := EncodeRegistryPol(dec, "MACHINE")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc, enc2) {
		t.Error("re-encode of decoded entries differs from the original")
	}
	// A non-PReg blob is rejected, empty content decodes to nothing.
	if _, err := DecodeRegistryPol([]byte("nope")); err == nil {
		t.Error("expected error on non-PReg data")
	}
	if e, err := DecodeRegistryPol(pregHeader); err != nil || len(e) != 0 {
		t.Errorf("empty PReg: %v entries, err %v", len(e), err)
	}
}

func TestHeader(t *testing.T) {
	out, err := EncodeRegistryPol(nil, "MACHINE")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, []byte("PReg\x01\x00\x00\x00")) {
		t.Fatalf("header = %x", out)
	}
}

func TestEncodeDWORD(t *testing.T) {
	// One REG_DWORD=1 entry: [key\0;value\0;<type le><size le>data]
	e := Entry{Key: "A\\B", ValueName: "V", Class: "MACHINE", Type: "REG_DWORD", Data: float64(1)}
	out, err := EncodeRegistryPol([]Entry{e}, "MACHINE")
	if err != nil {
		t.Fatal(err)
	}
	// MS-GPREG: [Key\0;Value\0;Type;Size;Data] — NUL-terminated key/value, ';' between every field.
	want := []byte("PReg\x01\x00\x00\x00")
	want = append(want, utf16z("[")...)
	want = append(want, utf16sz("A\\B")...)
	want = append(want, utf16z(";")...)
	want = append(want, utf16sz("V")...)
	want = append(want, utf16z(";")...)
	want = append(want, 0x04, 0x00, 0x00, 0x00) // type REG_DWORD
	want = append(want, utf16z(";")...)
	want = append(want, 0x04, 0x00, 0x00, 0x00) // size 4
	want = append(want, utf16z(";")...)
	want = append(want, 0x01, 0x00, 0x00, 0x00) // data 1
	want = append(want, utf16z("]")...)
	if !bytes.Equal(out, want) {
		t.Fatalf("got  %x\nwant %x", out, want)
	}
}

func TestEncodeSZTerminated(t *testing.T) {
	e := Entry{Key: "K", ValueName: "Home", Class: "MACHINE", Type: "REG_SZ", Data: "ab"}
	out, _ := EncodeRegistryPol([]Entry{e}, "MACHINE")
	// data must be UTF-16LE "ab" plus a NUL terminator: 61 00 62 00 00 00, size 6.
	if !bytes.Contains(out, []byte{0x61, 0x00, 0x62, 0x00, 0x00, 0x00}) {
		t.Fatalf("SZ data not terminated: %x", out)
	}
	// type REG_SZ(1) ';' size(6), with the MS-GPREG separator between the fields.
	if !bytes.Contains(out, []byte{0x01, 0x00, 0x00, 0x00, 0x3b, 0x00, 0x06, 0x00, 0x00, 0x00}) {
		t.Fatalf("SZ type/size wrong: %x", out)
	}
}

func TestClassFiltering(t *testing.T) {
	entries := []Entry{
		{Key: "K", ValueName: "M", Class: "MACHINE", Type: "REG_DWORD", Data: float64(1)},
		{Key: "K", ValueName: "U", Class: "USER", Type: "REG_DWORD", Data: float64(2)},
		{Key: "K", ValueName: "B", Class: "BOTH", Type: "REG_DWORD", Data: float64(3)},
	}
	m, _ := EncodeRegistryPol(entries, "MACHINE")
	u, _ := EncodeRegistryPol(entries, "USER")
	// Machine file has M and B, not U.
	if !bytes.Contains(m, utf16z("M")) || !bytes.Contains(m, utf16z("B")) || bytes.Contains(m, utf16z("U")) {
		t.Fatal("machine class filtering wrong")
	}
	if !bytes.Contains(u, utf16z("U")) || !bytes.Contains(u, utf16z("B")) || bytes.Contains(u, utf16z("M")) {
		t.Fatal("user class filtering wrong")
	}
}

// The JSON of `samba-tool gpo load` round-trips into Entry.
func TestParseLoadJSON(t *testing.T) {
	in := `[{"keyname":"Software\\Policies\\X","valuename":"V","class":"MACHINE","type":"REG_DWORD","data":1}]`
	var entries []Entry
	if err := json.Unmarshal([]byte(in), &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Key != `Software\Policies\X` || entries[0].Type != "REG_DWORD" {
		t.Fatalf("parsed %+v", entries)
	}
	if _, err := EncodeRegistryPol(entries, "MACHINE"); err != nil {
		t.Fatal(err)
	}
}

func TestUnsupportedType(t *testing.T) {
	_, err := EncodeRegistryPol([]Entry{{Type: "REG_WEIRD", Class: "MACHINE"}}, "MACHINE")
	if err == nil {
		t.Fatal("unsupported type must error")
	}
}
