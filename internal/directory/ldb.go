// Package directory writes and reads directory objects through Samba's own local tools: ldbsearch, ldbmodify,
// ldbdel, ldbrename on sam.ldb, and samba-tool dns with the DC machine account. It runs in the
// agent of the DC pod. Every user-provided value is base64-encoded in LDIF: no attribute injection.
package directory

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"
)

// Runner runs a program (agent.ExecRunner in the pod, a fake in tests).
type Runner interface {
	Run(ctx context.Context, stdin, name string, args ...string) (stdout, stderr string, err error)
}

// Entry is an LDAP entry; attribute names are lower case.
type Entry struct {
	DN    string
	Attrs map[string][]string
}

func (e Entry) First(attr string) string {
	if v := e.Attrs[strings.ToLower(attr)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// ErrNotFound is returned when an object does not exist.
var ErrNotFound = errors.New("object not found")

// LDB accesses the local directory database of the DC.
type LDB struct {
	Runner Runner
	URL    string // /var/lib/samba/private/sam.ldb
}

// Search returns the entries under base matching filter.
func (l *LDB) Search(ctx context.Context, base, scope, filter string, attrs ...string) ([]Entry, error) {
	args := []string{"-H", l.URL, "-b", base, "-s", scope}
	if filter != "" {
		args = append(args, filter)
	}
	args = append(args, attrs...)
	out, stderr, err := l.Runner.Run(ctx, "", "ldbsearch", args...)
	if err != nil {
		if noSuchObject(err, out+stderr) {
			return nil, nil
		}
		return nil, fmt.Errorf("ldbsearch: %w: %s", err, firstLine(stderr))
	}
	return ParseLDIF(out)
}

// ByGUID returns the object with this objectGUID, or ErrNotFound.
func (l *LDB) ByGUID(ctx context.Context, guid string, attrs ...string) (Entry, error) {
	if !validGUID(guid) {
		return Entry{}, fmt.Errorf("invalid objectGUID %q", guid)
	}
	es, err := l.Search(ctx, "<GUID="+guid+">", "base", "", attrs...)
	if err != nil {
		return Entry{}, err
	}
	if len(es) == 0 {
		return Entry{}, ErrNotFound
	}
	return es[0], nil
}

// Modify applies an LDIF change record (add, modify, delete) passed on stdin.
// Add applies an LDIF add record (records separated by a blank line) passed on stdin.
func (l *LDB) Add(ctx context.Context, ldif string) error {
	_, stderr, err := l.Runner.Run(ctx, ldif, "ldbadd", "-H", l.URL)
	if err != nil {
		return fmt.Errorf("ldbadd: %w: %s", err, firstLine(stderr))
	}
	return nil
}

func (l *LDB) Modify(ctx context.Context, ldif string) error {
	_, stderr, err := l.Runner.Run(ctx, ldif, "ldbmodify", "-H", l.URL)
	if err != nil {
		return fmt.Errorf("ldbmodify: %w: %s", err, firstLine(stderr))
	}
	return nil
}

// schemaUpdateOpt lets the ldb tools write the schema partition of sam.ldb; without it they refuse
// ("schema update failed: Cannot add/modify ... schema") because the schema is read-only by default.
const schemaUpdateOpt = "--option=dsdb:schema update allowed=true"

// AddSchema applies an LDIF add record to the schema partition (attributeSchema / classSchema /
// controlAccessRight entries). Schema extensions are IRREVERSIBLE in Active Directory.
func (l *LDB) AddSchema(ctx context.Context, ldif string) error {
	_, stderr, err := l.Runner.Run(ctx, ldif, "ldbadd", "-H", l.URL, schemaUpdateOpt)
	if err != nil {
		return fmt.Errorf("ldbadd (schema): %w: %s", err, firstLine(stderr))
	}
	return nil
}

// ModifySchema applies an LDIF modify record to the schema partition (e.g. adding mayContain to a class).
func (l *LDB) ModifySchema(ctx context.Context, ldif string) error {
	_, stderr, err := l.Runner.Run(ctx, ldif, "ldbmodify", "-H", l.URL, schemaUpdateOpt)
	if err != nil {
		return fmt.Errorf("ldbmodify (schema): %w: %s", err, firstLine(stderr))
	}
	return nil
}

// privilegedLDAPI returns the ldb URL of the DC's privileged LDAPI socket (root maps to SYSTEM over SASL
// EXTERNAL), derived from the sam.ldb path's private directory.
func (l *LDB) privilegedLDAPI() string {
	priv := filepath.Dir(l.URL) // /var/lib/samba/private
	return "ldapi://" + url.QueryEscape(filepath.Join(priv, "ldap_priv", "ldapi"))
}

// SchemaUpdateNow asks the RUNNING Samba to reload its schema, so a schema change written to the file with
// AddSchema/ModifySchema is served over LDAP without a process restart. It is an operational modify on the
// rootDSE, issued over the privileged LDAPI socket as SYSTEM — no domain credentials needed.
func (l *LDB) SchemaUpdateNow(ctx context.Context) error {
	ldif := "dn:\nchangetype: modify\nadd: schemaUpdateNow\nschemaUpdateNow: 1\n"
	_, stderr, err := l.Runner.Run(ctx, ldif, "ldbmodify", "-H", l.privilegedLDAPI())
	if err != nil {
		return fmt.Errorf("schemaUpdateNow: %w: %s", err, firstLine(stderr))
	}
	return nil
}

// Delete removes an object (not its children).
func (l *LDB) Delete(ctx context.Context, dn string) error {
	_, stderr, err := l.Runner.Run(ctx, "", "ldbdel", "-H", l.URL, dn)
	if err != nil {
		if noSuchObject(err, stderr) {
			return nil
		}
		return fmt.Errorf("ldbdel: %w: %s", err, firstLine(stderr))
	}
	return nil
}

// Rename moves an object to a new DN.
func (l *LDB) Rename(ctx context.Context, from, to string) error {
	_, stderr, err := l.Runner.Run(ctx, "", "ldbrename", "-H", l.URL, from, to)
	if err != nil {
		return fmt.Errorf("ldbrename: %w: %s", err, firstLine(stderr))
	}
	return nil
}

// ParseLDIF parses ldbsearch output: comments, folded lines, base64 values ("attr:: ...").
func ParseLDIF(out string) ([]Entry, error) {
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, " ") && len(lines) > 0 && lines[len(lines)-1] != "" {
			lines[len(lines)-1] += l[1:]
			continue
		}
		lines = append(lines, l)
	}
	var entries []Entry
	var cur *Entry
	flush := func() {
		if cur != nil { // the rootDSE has an empty DN
			entries = append(entries, *cur)
		}
		cur = nil
	}
	for _, l := range lines {
		if l == "" {
			flush()
			continue
		}
		if strings.HasPrefix(l, "#") {
			continue
		}
		name, value, b64 := splitAttr(l)
		if name == "" {
			continue
		}
		if b64 {
			dec, err := base64.StdEncoding.DecodeString(value)
			if err != nil {
				return nil, fmt.Errorf("invalid base64 for %s", name)
			}
			value = string(dec)
		}
		if strings.EqualFold(name, "dn") {
			flush()
			cur = &Entry{DN: value, Attrs: map[string][]string{}}
			continue
		}
		if cur == nil {
			continue
		}
		k := strings.ToLower(name)
		cur.Attrs[k] = append(cur.Attrs[k], value)
	}
	flush()
	return entries, nil
}

func splitAttr(l string) (name, value string, b64 bool) {
	i := strings.IndexByte(l, ':')
	if i <= 0 {
		return "", "", false
	}
	name, rest := l[:i], l[i+1:]
	if strings.HasPrefix(rest, ":") {
		return name, strings.TrimSpace(rest[1:]), true
	}
	return name, strings.TrimPrefix(rest, " "), false
}

// LDIF builds a change record. Values are always base64-encoded.
type LDIF struct {
	b strings.Builder
}

func NewAdd(dn string, attrs map[string][]string) string {
	var l LDIF
	l.line("dn", dn)
	l.b.WriteString("changetype: add\n")
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		for _, v := range attrs[k] {
			l.line(k, v)
		}
	}
	return l.b.String()
}

// Change is one modification of a modify record.
type Change struct {
	Op     string // replace, add, delete
	Attr   string
	Values []string
}

func NewModify(dn string, changes ...Change) string {
	var l LDIF
	l.line("dn", dn)
	l.b.WriteString("changetype: modify\n")
	for i, c := range changes {
		if i > 0 {
			l.b.WriteString("-\n")
		}
		fmt.Fprintf(&l.b, "%s: %s\n", c.Op, c.Attr)
		for _, v := range c.Values {
			l.line(c.Attr, v)
		}
	}
	return l.b.String()
}

func (l *LDIF) line(attr, value string) {
	fmt.Fprintf(&l.b, "%s:: %s\n", attr, base64.StdEncoding.EncodeToString([]byte(value)))
}

// UnicodePwd encodes a password for the unicodePwd attribute: UTF-16LE of the quoted password.
func UnicodePwd(pw string) string {
	u := utf16.Encode([]rune(`"` + pw + `"`))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return string(b)
}

// EscapeRDN escapes a value for use in a DN component (RFC 4514).
func EscapeRDN(v string) string {
	var b strings.Builder
	for i, r := range v {
		switch {
		case strings.ContainsRune(`,+"\<>;=`, r):
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '#' && i == 0, r == ' ' && (i == 0 || i == len(v)-1):
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20:
			fmt.Fprintf(&b, "\\%02x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// EscapeFilter escapes a value for an LDAP filter (RFC 4515).
func EscapeFilter(v string) string {
	r := strings.NewReplacer(`\`, `\5c`, `*`, `\2a`, `(`, `\28`, `)`, `\29`, "\x00", `\00`)
	return r.Replace(v)
}

// noSuchObject recognizes LDAP_NO_SUCH_OBJECT: exit status 32 of the ldb tools, or its message.
func noSuchObject(err error, output string) bool {
	var ee interface{ ExitCode() int }
	if errors.As(err, &ee) && ee.ExitCode() == 32 {
		return true
	}
	return strings.Contains(output, "No such object")
}

func validGUID(g string) bool {
	if len(g) != 36 {
		return false
	}
	for i, c := range g {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
