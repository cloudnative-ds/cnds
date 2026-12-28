// Package sysvolsync replicates a Samba DC's SYSVOL tree between DCs without DFS-R and without shelling out
// to rsync. Samba has no SYSVOL replication; the community bricolage is rsync + `samba-tool ntacl
// sysvolreset`, which re-derives ACLs (lossy). Here the content is synced whole-file (SYSVOL is small files,
// rarely changed — the rsync delta algorithm buys nothing) and the NT ACL is carried verbatim.
//
// It carries the ACL by copying the `user.NTACL` extended attribute byte-for-byte, for directories as well
// as files (Q-09). cnds stores the NT security descriptor in `user.NTACL` (not `security.NTACL`)
// precisely because the DC container is unprivileged (decisions 0006/0015), so an ordinary process can read
// and write it — no CAP_SYS_ADMIN, no `samba-tool`. Valid because every DC of a domain runs the same pinned
// image, hence the same xattr format.
//
// The model is single-authority fan-out: the PDC emulator holds the authoritative SYSVOL, replicas pull from
// it. There is thus no multi-writer conflict to resolve (unlike DFS-R). It works in Managed and Detached
// alike, and covers out-of-band content (RSAT edits, manual scripts), unlike per-DC GPO materialization.
package sysvolsync

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
)

// XattrName is the extended attribute that holds the NT security descriptor (see the package doc).
const XattrName = "user.NTACL"

// Entry is one file OR directory in a SYSVOL manifest. Directories are carried explicitly (Q-09) so their
// NT ACL replicates too — a GPO folder (Policies/{GUID}/…) whose directory ACL is wrong denies Group Policy
// processing on a client talking to that replica. A directory entry has IsDir set, an empty SHA256 and no
// content; it is compared and applied by its NT ACL and mode alone.
type Entry struct {
	Path   string `json:"path"`            // slash-separated, relative to the synced root
	Size   int64  `json:"size"`            //
	Mode   uint32 `json:"mode"`            // permission bits
	SHA256 string `json:"sha256"`          // of the file content (empty for a directory)
	IsDir  bool   `json:"isDir,omitempty"` // true for a directory entry (no content, NT ACL + mode only)
	NTACL  []byte `json:"ntacl,omitempty"` // raw user.NTACL xattr, nil if absent
}

// Manifest walks root and returns one Entry per regular file, sorted by path. A missing root yields an empty
// manifest (nothing to serve yet), not an error.
func Manifest(root string) ([]Entry, error) {
	var entries []Entry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && p == root {
				return filepath.SkipDir
			}
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			if rel == "." {
				return nil // the synced root itself is created by Apply; do not carry it as an entry
			}
			entries = append(entries, Entry{
				Path:  filepath.ToSlash(rel),
				Mode:  uint32(info.Mode().Perm()),
				IsDir: true,
				NTACL: getxattr(p),
			})
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(p) // #nosec G122 -- SYSVOL tree written by the DC itself, operator-controlled
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		entries = append(entries, Entry{
			Path:   filepath.ToSlash(rel),
			Size:   info.Size(),
			Mode:   uint32(info.Mode().Perm()),
			SHA256: hex.EncodeToString(sum[:]),
			NTACL:  getxattr(p),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a, b Entry) int { return cmp.Compare(a.Path, b.Path) })
	return entries, nil
}

// Diff returns the entries from want that are new or changed relative to have (by content hash or NT ACL),
// and the relative paths present in have but not want (to delete).
func Diff(have, want []Entry) (fetch []Entry, remove []string) {
	byPath := make(map[string]Entry, len(have))
	for _, e := range have {
		byPath[e.Path] = e
	}
	keep := make(map[string]bool, len(want))
	for _, w := range want {
		keep[w.Path] = true
		h, ok := byPath[w.Path]
		if !ok || h.SHA256 != w.SHA256 || !bytes.Equal(h.NTACL, w.NTACL) || h.Mode != w.Mode {
			fetch = append(fetch, w)
		}
	}
	for _, h := range have {
		if !keep[h.Path] {
			remove = append(remove, h.Path)
		}
	}
	return fetch, remove
}

// Apply makes root match want: it fetches the content of each changed/new entry through get, writes it with
// the entry's mode and NT ACL, and removes the listed paths. Writes are atomic (temp file + rename) so a
// reader never sees a half-written policy file.
func Apply(root string, fetch []Entry, remove []string, get func(path string) ([]byte, error)) error {
	for _, e := range fetch {
		// The manifest comes from a peer DC and is untrusted: a path escaping root (e.g. "../..") would let a
		// compromised peer write outside SYSVOL. Bound it to root before fetching or writing (S-13), with the
		// same clamp the server applies to served paths.
		dst, ok := safeJoin(root, e.Path)
		if !ok {
			return fmt.Errorf("sysvol entry %q escapes the synced root", e.Path)
		}
		if e.IsDir {
			// A directory entry carries no content, only its NT ACL and mode (Q-09). fetch is in sorted (parent
			// before child) order, so a directory is created before the files under it.
			if err := os.MkdirAll(dst, fs.FileMode(e.Mode)); err != nil {
				return err
			}
			if e.NTACL != nil {
				if err := setxattr(dst, e.NTACL); err != nil {
					return fmt.Errorf("set NT ACL on dir %s: %w", e.Path, err)
				}
			}
			continue
		}
		data, err := get(e.Path)
		if err != nil {
			return fmt.Errorf("fetch %s: %w", e.Path, err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != e.SHA256 {
			return fmt.Errorf("fetch %s: checksum mismatch", e.Path)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		tmp := dst + ".sysvolsync"
		if err := os.WriteFile(tmp, data, fs.FileMode(e.Mode)); err != nil {
			return err
		}
		if e.NTACL != nil {
			if err := setxattr(tmp, e.NTACL); err != nil {
				_ = os.Remove(tmp)
				return fmt.Errorf("set NT ACL on %s: %w", e.Path, err)
			}
		}
		if err := os.Rename(tmp, dst); err != nil {
			return err
		}
	}
	// Remove deepest paths first (reverse lexical order) so a directory is emptied of its files and
	// sub-directories before it is itself removed.
	slices.Sort(remove)
	slices.Reverse(remove)
	for _, rel := range remove {
		dst, ok := safeJoin(root, rel) // untrusted peer path: never remove outside root (S-13)
		if !ok {
			return fmt.Errorf("sysvol path %q escapes the synced root", rel)
		}
		if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func getxattr(path string) []byte {
	// Size probe then read; absent attribute or unsupported FS yields nil (best effort).
	n, err := unix.Getxattr(path, XattrName, nil)
	if err != nil || n <= 0 {
		return nil
	}
	buf := make([]byte, n)
	n, err = unix.Getxattr(path, XattrName, buf)
	if err != nil || n <= 0 {
		return nil
	}
	return buf[:n]
}

func setxattr(path string, value []byte) error {
	return unix.Setxattr(path, XattrName, value, 0)
}
