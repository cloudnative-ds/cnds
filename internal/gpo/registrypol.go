// Package gpo builds Group Policy artifacts: the Registry.pol (PReg) binary and the groupPolicyContainer
// LDIF. The agent writes these directly (no privileged samba-tool gpo load),
package gpo

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

// Registry value types (a subset of MS-DTYP, as used in GPO registry policies).
const (
	regSZ       = 1
	regExpandSZ = 2
	regBinary   = 3
	regDWORD    = 4
	regMultiSZ  = 7
	regQWORD    = 11
)

var typeCodes = map[string]uint32{
	"REG_SZ": regSZ, "REG_EXPAND_SZ": regExpandSZ, "REG_BINARY": regBinary,
	"REG_DWORD": regDWORD, "REG_MULTI_SZ": regMultiSZ, "REG_QWORD": regQWORD,
}

// RegistryExtensionNames is the gPC{Machine,User}ExtensionNames value a GPO must carry for Windows to invoke
// the Registry client-side extension on its Registry.pol. Without it the GPO is linked but its settings are
// silently ignored on the client (it does not even appear in gpresult). It names the Registry CSE GUID and
// the Administrative Templates tool-extension GUID (MS-GPOL 2.2.4).
const RegistryExtensionNames = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"

// Entry mirrors one record of the `samba-tool gpo load` JSON input.
type Entry struct {
	Key       string `json:"keyname"`
	ValueName string `json:"valuename"`
	Class     string `json:"class"` // MACHINE | USER | BOTH
	Type      string `json:"type"`
	Data      any    `json:"data"`
}

// pregHeader is the signature "PReg" followed by the format version 1 (little-endian).
var pregHeader = []byte{'P', 'R', 'e', 'g', 0x01, 0x00, 0x00, 0x00}

// InClass reports whether an entry belongs to the Machine or User side.
func (e Entry) InClass(class string) bool {
	c := e.Class
	if c == "" || c == "BOTH" {
		return true
	}
	return c == class
}

// EncodeRegistryPol renders the Registry.pol bytes for the entries of one class ("MACHINE" or "USER").
// Per MS-GPREG (the NDR preg.file format Samba and Windows parse), each entry is:
//
//	'[' Key '\0' ';' Value '\0' ';' Type(4 LE) ';' Size(4 LE) ';' Data ']'
//
// Key and Value are NUL-terminated UTF-16LE strings, and a ';' separates every field (including between
// Type, Size and Data). Omitting the terminators or those separators yields a file Windows silently ignores
// and Samba's parser rejects ("Buffer Size Error").
func EncodeRegistryPol(entries []Entry, class string) ([]byte, error) {
	var b bytes.Buffer
	b.Write(pregHeader)
	semi := utf16z(";")
	for _, e := range entries {
		if !e.InClass(class) {
			continue
		}
		code, ok := typeCodes[e.Type]
		if !ok {
			return nil, fmt.Errorf("unsupported registry type %q", e.Type)
		}
		data, err := encodeData(e.Type, e.Data)
		if err != nil {
			return nil, fmt.Errorf("value %s\\%s: %w", e.Key, e.ValueName, err)
		}
		b.Write(utf16z("["))
		b.Write(utf16sz(e.Key)) // NUL-terminated
		b.Write(semi)
		b.Write(utf16sz(e.ValueName)) // NUL-terminated
		b.Write(semi)
		_ = binary.Write(&b, binary.LittleEndian, code)
		b.Write(semi)
		_ = binary.Write(&b, binary.LittleEndian, uint32(len(data)))
		b.Write(semi)
		b.Write(data)
		b.Write(utf16z("]"))
	}
	return b.Bytes(), nil
}

// typeNames is the inverse of typeCodes, for decoding.
var typeNames = map[uint32]string{
	regSZ: "REG_SZ", regExpandSZ: "REG_EXPAND_SZ", regBinary: "REG_BINARY",
	regDWORD: "REG_DWORD", regMultiSZ: "REG_MULTI_SZ", regQWORD: "REG_QWORD",
}

// DecodeRegistryPol parses PReg bytes back into entries — the inverse of EncodeRegistryPol — so a GPO's
// on-disk Registry.pol can be shown as policy.json (e.g. to import an unmanaged GPO without loss). The class
// is left empty; the caller sets it from which file (Machine/ or User/) the bytes came from. Data decodes to
// the same shapes EncodeRegistryPol accepts, so a decoded entry re-encodes identically.
func DecodeRegistryPol(data []byte) ([]Entry, error) {
	if len(data) < len(pregHeader) || !bytes.Equal(data[:len(pregHeader)], pregHeader) {
		return nil, fmt.Errorf("not a PReg file")
	}
	p := data[len(pregHeader):]
	readStr := func() (string, error) {
		var u []uint16
		for {
			if len(p) < 2 {
				return "", fmt.Errorf("truncated string")
			}
			c := binary.LittleEndian.Uint16(p)
			p = p[2:]
			if c == 0 {
				break
			}
			u = append(u, c)
		}
		return string(utf16.Decode(u)), nil
	}
	expect := func(ch rune) error {
		if len(p) < 2 || binary.LittleEndian.Uint16(p) != uint16(ch) {
			return fmt.Errorf("expected %q delimiter", ch)
		}
		p = p[2:]
		return nil
	}
	u32 := func() (uint32, error) {
		if len(p) < 4 {
			return 0, fmt.Errorf("truncated uint32")
		}
		v := binary.LittleEndian.Uint32(p)
		p = p[4:]
		return v, nil
	}
	var out []Entry
	for len(p) > 0 {
		if err := expect('['); err != nil {
			return nil, err
		}
		key, err := readStr()
		if err != nil {
			return nil, err
		}
		if err := expect(';'); err != nil {
			return nil, err
		}
		val, err := readStr()
		if err != nil {
			return nil, err
		}
		if err := expect(';'); err != nil {
			return nil, err
		}
		code, err := u32()
		if err != nil {
			return nil, err
		}
		if err := expect(';'); err != nil {
			return nil, err
		}
		size, err := u32()
		if err != nil {
			return nil, err
		}
		if err := expect(';'); err != nil {
			return nil, err
		}
		if uint32(len(p)) < size {
			return nil, fmt.Errorf("truncated data (%d < %d)", len(p), size)
		}
		raw := p[:size]
		p = p[size:]
		if err := expect(']'); err != nil {
			return nil, err
		}
		typ, ok := typeNames[code]
		if !ok {
			return nil, fmt.Errorf("unknown registry type code %d", code)
		}
		d, err := decodeData(typ, raw)
		if err != nil {
			return nil, err
		}
		out = append(out, Entry{Key: key, ValueName: val, Type: typ, Data: d})
	}
	return out, nil
}

func decodeData(typ string, raw []byte) (any, error) {
	switch typ {
	case "REG_SZ", "REG_EXPAND_SZ":
		u := make([]uint16, 0, len(raw)/2)
		for i := 0; i+1 < len(raw); i += 2 {
			c := binary.LittleEndian.Uint16(raw[i:])
			if c == 0 {
				break
			}
			u = append(u, c)
		}
		return string(utf16.Decode(u)), nil
	case "REG_DWORD":
		if len(raw) < 4 {
			return nil, fmt.Errorf("short REG_DWORD")
		}
		return int64(binary.LittleEndian.Uint32(raw)), nil
	case "REG_QWORD":
		if len(raw) < 8 {
			return nil, fmt.Errorf("short REG_QWORD")
		}
		return int64(binary.LittleEndian.Uint64(raw)), nil
	case "REG_BINARY":
		b := make([]any, len(raw))
		for i, v := range raw {
			b[i] = int64(v)
		}
		return b, nil
	case "REG_MULTI_SZ":
		var ss []any
		var u []uint16
		for i := 0; i+1 < len(raw); i += 2 {
			c := binary.LittleEndian.Uint16(raw[i:])
			if c == 0 {
				if len(u) > 0 {
					ss = append(ss, string(utf16.Decode(u)))
					u = nil
				}
				continue
			}
			u = append(u, c)
		}
		return ss, nil
	}
	return nil, fmt.Errorf("unsupported type %q", typ)
}

// utf16z returns the UTF-16LE bytes of s, without a terminator (the PReg delimiters are single chars).
func utf16z(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[2*i:], c)
	}
	return out
}

// utf16sz returns the UTF-16LE bytes of s with a terminating NUL.
func utf16sz(s string) []byte {
	return append(utf16z(s), 0x00, 0x00)
}

func encodeData(typ string, data any) ([]byte, error) {
	switch typ {
	case "REG_SZ", "REG_EXPAND_SZ":
		s, ok := data.(string)
		if !ok {
			return nil, fmt.Errorf("expected a string")
		}
		return utf16sz(s), nil
	case "REG_DWORD":
		n, err := asUint64(data)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 4)
		binary.LittleEndian.PutUint32(out, uint32(n))
		return out, nil
	case "REG_QWORD":
		n, err := asUint64(data)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 8)
		binary.LittleEndian.PutUint64(out, n)
		return out, nil
	case "REG_BINARY":
		return asBytes(data)
	case "REG_MULTI_SZ":
		arr, ok := data.([]any)
		if !ok {
			return nil, fmt.Errorf("expected a list of strings")
		}
		var b bytes.Buffer
		for _, v := range arr {
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("expected strings")
			}
			b.Write(utf16sz(s))
		}
		b.Write([]byte{0x00, 0x00}) // final terminator
		return b.Bytes(), nil
	}
	return nil, fmt.Errorf("unsupported type %q", typ)
}

func asUint64(v any) (uint64, error) {
	switch n := v.(type) {
	case float64:
		return uint64(int64(n)), nil
	case int:
		return uint64(n), nil
	case int64:
		return uint64(n), nil
	case uint64:
		return n, nil
	}
	return 0, fmt.Errorf("expected a number, got %T", v)
}

func asBytes(v any) ([]byte, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("expected a list of byte values")
	}
	out := make([]byte, len(arr))
	for i, e := range arr {
		n, err := asUint64(e)
		if err != nil || n > 255 {
			return nil, fmt.Errorf("invalid byte at %d", i)
		}
		out[i] = byte(n)
	}
	return out, nil
}
