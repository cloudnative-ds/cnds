package msmeta

import (
	"strings"
	"unicode/utf16"
)

// DecodeMetadata returns the UTF-8 text of a metadata document whose bytes may be UTF-16LE (with or without a
// BOM — Microsoft Update metadata is UTF-16LE, and the store keeps it without a BOM) or already UTF-8.
func DecodeMetadata(raw []byte) string {
	switch {
	case len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE: // UTF-16LE BOM
		return decodeUTF16LE(raw[2:])
	case len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF: // UTF-16BE BOM
		return decodeUTF16BE(raw[2:])
	case len(raw) >= 2 && raw[0] != 0x00 && raw[1] == 0x00: // BOM-less UTF-16LE (ASCII char + 0x00)
		return decodeUTF16LE(raw)
	default:
		return strings.TrimPrefix(string(raw), string(rune(0xFEFF)))
	}
}

func decodeUTF16LE(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	return string(utf16.Decode(u))
}

func decodeUTF16BE(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
	}
	return string(utf16.Decode(u))
}
