package serversync

import (
	"bytes"
	"fmt"
	"io"

	cabinet "github.com/abemedia/go-cabinet"
)

// cabDecompress extracts the single file from a Microsoft Cabinet (MSCF) blob — the form GetUpdateData returns
// for large updates in XmlUpdateBlobCompressed. Windows update cabinets use LZX (and sometimes MSZIP); go-cabinet (pure
// Go, cgo-free, MIT) registers both decompressors, so a plain Open covers either. The Windows reference uses
// the Cabinet API for the same effect.
func cabDecompress(raw []byte) (string, error) {
	rd, err := cabinet.NewReader(bytes.NewReader(raw))
	if err != nil {
		return "", fmt.Errorf("open CAB: %w", err)
	}
	if len(rd.Files) == 0 {
		return "", fmt.Errorf("CAB has no files")
	}
	f, err := rd.Files[0].Open()
	if err != nil {
		return "", fmt.Errorf("open CAB file: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(f)
	if err != nil {
		return "", fmt.Errorf("read CAB file: %w", err)
	}
	return string(data), nil
}
