package directory

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// DNS manages records of the AD zone with samba-tool dns, authenticated as the DC machine account over
// Kerberos (-P --use-kerberos=required): NTLM is disabled by the Hardened profile.
type DNS struct {
	Runner Runner
	Server string // FQDN of this DC
	Zone   string
}

func (d *DNS) auth() []string { return []string{"-P", "--use-kerberos=required"} }

// zoneOr returns the given zone, or the DC's default (forward) AD zone when empty.
func (d *DNS) zoneOr(zone string) string {
	if zone == "" {
		return d.Zone
	}
	return zone
}

// Query returns the normalized data of the records of name and type in zone (empty = the default AD zone);
// none when the name does not exist.
func (d *DNS) Query(ctx context.Context, zone, name, typ string) ([]string, error) {
	args := append([]string{"dns", "query", d.Server, d.zoneOr(zone), name, typ}, d.auth()...)
	out, stderr, err := d.Runner.Run(ctx, "", "samba-tool", args...)
	if err != nil {
		if strings.Contains(out+stderr, "WERR_DNS_ERROR_NAME_DOES_NOT_EXIST") {
			return nil, nil
		}
		return nil, fmt.Errorf("samba-tool dns query: %w: %s", err, firstLine(stderr))
	}
	return ParseQuery(out, typ), nil
}

func (d *DNS) Add(ctx context.Context, zone, name, typ, data string) error {
	return d.change(ctx, "add", zone, name, typ, data)
}

func (d *DNS) Delete(ctx context.Context, zone, name, typ, data string) error {
	return d.change(ctx, "delete", zone, name, typ, data)
}

func (d *DNS) change(ctx context.Context, op, zone, name, typ, data string) error {
	arg := data
	if typ == "TXT" {
		arg = `"` + strings.ReplaceAll(data, `"`, `\"`) + `"` // one string, spaces kept
	}
	args := append([]string{"dns", op, d.Server, d.zoneOr(zone), name, typ, arg}, d.auth()...)
	out, stderr, err := d.Runner.Run(ctx, "", "samba-tool", args...)
	if err != nil {
		if op == "delete" && strings.Contains(out+stderr, "DOES_NOT_EXIST") {
			return nil
		}
		return fmt.Errorf("samba-tool dns %s: %w: %s", op, err, firstLine(stderr+out))
	}
	return nil
}

// ZoneExists reports whether the named zone (forward or reverse) is present in this DC's AD DNS.
func (d *DNS) ZoneExists(ctx context.Context, zone string) (bool, error) {
	args := append([]string{"dns", "zoneinfo", d.Server, zone}, d.auth()...)
	out, stderr, err := d.Runner.Run(ctx, "", "samba-tool", args...)
	if err != nil {
		if strings.Contains(out+stderr, "DOES_NOT_EXIST") || strings.Contains(out+stderr, "ZONE_DOES_NOT_EXIST") {
			return false, nil
		}
		return false, fmt.Errorf("samba-tool dns zoneinfo: %w: %s", err, firstLine(stderr+out))
	}
	return true, nil
}

// ZoneCreate creates the named zone (idempotent: an already-existing zone is not an error).
func (d *DNS) ZoneCreate(ctx context.Context, zone string) error {
	args := append([]string{"dns", "zonecreate", d.Server, zone}, d.auth()...)
	out, stderr, err := d.Runner.Run(ctx, "", "samba-tool", args...)
	if err != nil {
		if strings.Contains(out+stderr, "ALREADY_EXISTS") {
			return nil
		}
		return fmt.Errorf("samba-tool dns zonecreate: %w: %s", err, firstLine(stderr+out))
	}
	return nil
}

// ZoneDelete removes the named zone and every record it holds (idempotent).
func (d *DNS) ZoneDelete(ctx context.Context, zone string) error {
	args := append([]string{"dns", "zonedelete", d.Server, zone}, d.auth()...)
	out, stderr, err := d.Runner.Run(ctx, "", "samba-tool", args...)
	if err != nil {
		if strings.Contains(out+stderr, "DOES_NOT_EXIST") {
			return nil
		}
		return fmt.Errorf("samba-tool dns zonedelete: %w: %s", err, firstLine(stderr+out))
	}
	return nil
}

var queryLine = regexp.MustCompile(`^\s*([A-Z]+): (.*) \(flags=[0-9a-f]+, serial=\d+, ttl=\d+\)\s*$`)
var srvValue = regexp.MustCompile(`^(\S+) \((\d+), (\d+), (\d+)\)$`)

// ParseQuery extracts the data of the records of one type from `samba-tool dns query`, normalized like Normalize.
func ParseQuery(out, typ string) []string {
	var data []string
	for l := range strings.SplitSeq(out, "\n") {
		m := queryLine.FindStringSubmatch(l)
		if m == nil || m[1] != typ {
			continue
		}
		v := m[2]
		switch typ {
		case "SRV":
			if s := srvValue.FindStringSubmatch(v); s != nil {
				v = fmt.Sprintf("%s %s %s %s", s[1], s[2], s[3], s[4])
			}
		case "TXT":
			v = strings.TrimSuffix(strings.TrimPrefix(v, `"`), `"`)
		}
		data = append(data, Normalize(typ, v))
	}
	return data
}

// Normalize gives the canonical form of record data, so that spec values and query output compare.
func Normalize(typ, v string) string {
	v = strings.TrimSpace(v)
	switch typ {
	case "A", "AAAA":
		if ip := net.ParseIP(v); ip != nil {
			return ip.String()
		}
	case "CNAME":
		return strings.ToLower(strings.TrimSuffix(v, "."))
	case "SRV":
		f := strings.Fields(v)
		if len(f) == 4 {
			f[0] = strings.ToLower(strings.TrimSuffix(f[0], "."))
			return strings.Join(f, " ")
		}
	}
	return v
}
