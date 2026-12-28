// Package samba holds everything that knows Samba: smb.conf generation, the DC lifecycle
// channel (samba-tool through the exec API) and the parsing of samba-tool outputs.
package samba

import (
	"fmt"
	"slices"
	"strings"
)

// Paths inside the DC container. They match images/dc/entrypoint.sh and the pod built by the operator.
const (
	// DCContainer is the name of the Samba container in a DC pod.
	DCContainer = "samba"
	StateDir    = "/var/lib/samba"
	ConfigDir   = "/etc/cnds/config"
	ConfigFile  = ConfigDir + "/smb.conf"
	TLSDir      = "/etc/cnds/tls"
	TLSCertFile = TLSDir + "/tls.crt"
	TLSKeyFile  = TLSDir + "/tls.key"
	TLSCAFile   = TLSDir + "/ca.crt"

	// DRSUAPIPort is fixed so that peers never cache a stale dynamic port.
	DRSUAPIPort = 49152
	// RPCDynamicFirst and RPCDynamicLast bound the dynamic RPC range; each port is exposed by the DC Service.
	RPCDynamicFirst = 49153
	RPCDynamicLast  = 49167
)

// Profile names, mirrored from the API to keep this package free of Kubernetes types.
const (
	ProfileHardened   = "Hardened"
	ProfileCompatible = "Compatible"
)

// hardened lists the [global] settings of the Hardened profile. Names were validated against
// testparm of Samba 4.24.7 (docs/j0-findings.md §7); their effect is proven by the J3 e2e suite.
var hardened = []param{
	{"server min protocol", "SMB3_11"},
	{"server signing", "mandatory"},
	{"server smb encrypt", "required"},
	{"ntlm auth", "disabled"},
	// "yes" already PERMITS simple binds over TLS (it only rejects SASL binds without channel binding) — so
	// it does not block LDAP federation. The blocker for simple-bind clients is `ntlm auth` below, not this.
	// (allow_sasl_over_tls is a deprecated alias slated for removal; do not use it.)
	{"ldap server require strong auth", "yes"},
	{"restrict anonymous", "2"},
	{"disable netbios", "yes"},
	{"smb ports", "445"},
	{"kerberos encryption types", "strong"},
}

type param struct{ name, value string }

// Config is everything needed to render the smb.conf of one DC.
type Config struct {
	Realm           string // upper case realm, CORP.EXAMPLE.ORG
	Workgroup       string // NetBIOS domain name
	NetbiosHostName string // NetBIOS name of this DC, DC-0
	RegisteredIP    string // address the DC registers in the AD zone
	DNSForwarders   []string
	Profile         string
	Overrides       map[string]string
	// KDC ticket policy in hours; 0 leaves Samba's default (kdc:user/service ticket + renewal lifetime).
	KDCUserTicketLifetime    int
	KDCServiceTicketLifetime int
	KDCRenewalLifetime       int
}

// Weakening is an override that contradicts the Hardened profile.
type Weakening struct {
	Parameter string
	Hardened  string
	Value     string
}

func (w Weakening) String() string {
	return fmt.Sprintf("%s=%q (Hardened: %q)", w.Parameter, w.Value, w.Hardened)
}

// normName gives the canonical form Samba uses to compare parameter names: case and spaces do not matter.
func normName(n string) string {
	k := strings.ToLower(strings.Join(strings.Fields(n), ""))
	if c, ok := paramAliases[k]; ok {
		return c
	}
	return k
}

// paramAliases maps well-known Samba synonyms of security-relevant parameters to their canonical name, so an
// override cannot weaken a hardened/imposed parameter under an alias without the guard and the weakening
// report seeing it (S-09, "weakening synonyms"). Best-effort on the security-critical set, not every alias.
var paramAliases = map[string]string{
	"minprotocol": "serverminprotocol", // synonym of `server min protocol`
	"maxprotocol": "servermaxprotocol", // synonym of `server max protocol`
	"smbencrypt":  "serversmbencrypt",  // legacy global form of `server smb encrypt`
}

// safeConfValue reports whether v can be written as the value of an smb.conf line without breaking out of it
// (S-09). Parameter keys are whitespace-collapsed by strings.Fields before use, so only values and free-form
// tokens — share paths, group names — need this newline guard.
func safeConfValue(v string) bool {
	return !strings.ContainsAny(v, "\n\r")
}

// commandExecParams are smb.conf parameters whose value Samba runs as a shell command. They have no place in
// a declarative, hardened member, and letting a SambaFileServer author set one is root command execution in
// the pod, triggered by a client connection (R-09). They are refused outright, matched on the NORMALIZED
// name (normName collapses case/spaces and resolves synonyms) so a variant cannot slip past.
var commandExecParams = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range []string{
		"preexec", "postexec", "root preexec", "root postexec", "preexec close", "root preexec close",
		"panic action", "add user script", "add machine script", "add group script",
		"delete user script", "delete group script", "add user to group script",
		"delete user from group script", "set primary group script", "rename user script",
		"wins hook", "message command", "magic script", "log nt token command", "dfree command",
		"username map script", "add share command", "change share command", "delete share command",
		"shutdown script", "abort shutdown script",
	} {
		m[normName(n)] = true
	}
	return m
}()

// validateOverrides rejects override parameters that could inject smb.conf lines (a key carrying a section
// bracket, comment or assignment, or a value spanning lines — S-09) or run a command (R-09). Both the DC and
// the member renderers use it, so the two entry points cannot drift apart.
func validateOverrides(overrides map[string]string) error {
	for k, v := range overrides {
		if strings.TrimSpace(k) == "" || strings.ContainsAny(k, "=[]\n\r#;") {
			return fmt.Errorf("invalid parameter name %q", k)
		}
		if commandExecParams[normName(k)] {
			return fmt.Errorf("parameter %q runs a command and is not allowed in an override", k)
		}
		if !safeConfValue(v) {
			return fmt.Errorf("invalid value for %q: line breaks are not allowed", k)
		}
	}
	return nil
}

func normValue(v string) string {
	return strings.ToLower(strings.Join(strings.Fields(v), " "))
}

// imposed returns the parameters the operator always sets. They cannot be overridden.
func (c Config) imposed() []param {
	ps := []param{
		{"netbios name", c.NetbiosHostName},
		{"realm", c.Realm},
		{"workgroup", c.Workgroup},
		{"server role", "active directory domain controller"},
		{"idmap_ldb:use rfc2307", "yes"},
		// No privileged container: NT ACLs live in user.NTACL.
		{"acl_xattr:security_acl_name", "user.NTACL"},
		{"rpc server port:drsuapi", fmt.Sprint(DRSUAPIPort)},
		{"rpc server dynamic port range", fmt.Sprintf("%d-%d", RPCDynamicFirst, RPCDynamicLast)},
		// Register the Service address, never the pod address (docs/j0-findings.md §3).
		{"dns update command", "/usr/sbin/samba_dnsupdate --current-ip=" + c.RegisteredIP},
		{"tls enabled", "yes"},
		{"tls certfile", TLSCertFile},
		{"tls keyfile", TLSKeyFile},
		{"tls cafile", TLSCAFile},
	}
	if len(c.DNSForwarders) > 0 {
		ps = append(ps, param{"dns forwarder", strings.Join(c.DNSForwarders, " ")})
	}
	// KDC ticket policy (spec.security.kerberos). Only set when pinned; 0 leaves Samba's built-in default.
	if c.KDCUserTicketLifetime > 0 {
		ps = append(ps, param{"kdc:user ticket lifetime", fmt.Sprint(c.KDCUserTicketLifetime)})
	}
	if c.KDCServiceTicketLifetime > 0 {
		ps = append(ps, param{"kdc:service ticket lifetime", fmt.Sprint(c.KDCServiceTicketLifetime)})
	}
	if c.KDCRenewalLifetime > 0 {
		ps = append(ps, param{"kdc:renewal lifetime", fmt.Sprint(c.KDCRenewalLifetime)})
	}
	return ps
}

// ProvisionOptions are the smb.conf options passed to `samba-tool domain provision` or `join`:
// those that change what provisioning writes (ACL storage) or what it registers.
func (c Config) ProvisionOptions() []string {
	var out []string
	for _, p := range c.imposed() {
		switch p.name {
		case "acl_xattr:security_acl_name", "dns forwarder", "dns update command",
			"rpc server port:drsuapi", "rpc server dynamic port range":
			out = append(out, p.name+" = "+p.value)
		}
	}
	return out
}

// Render returns the full smb.conf and the overrides that weaken the Hardened profile.
// The output is deterministic: rendering the same Config twice gives the same bytes.
func Render(c Config) (string, []Weakening, error) {
	if err := c.validate(); err != nil {
		return "", nil, err
	}
	imposed := c.imposed()
	imposedNames := map[string]bool{}
	for _, p := range imposed {
		imposedNames[normName(p.name)] = true
	}
	// Server-wide security baseline, then explicit overrides.
	final := []param{}
	index := map[string]int{}
	set := func(p param) {
		k := normName(p.name)
		if i, ok := index[k]; ok {
			final[i].value = p.value
			return
		}
		index[k] = len(final)
		final = append(final, p)
	}
	if c.Profile == ProfileHardened {
		for _, p := range hardened {
			set(p)
		}
	}
	var weak []Weakening
	keys := make([]string, 0, len(c.Overrides))
	for k := range c.Overrides {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if imposedNames[normName(k)] {
			return "", nil, fmt.Errorf("parameter %q is managed by the operator and cannot be overridden", k)
		}
		v := c.Overrides[k]
		if c.Profile == ProfileHardened {
			for _, h := range hardened {
				if normName(h.name) == normName(k) && normValue(h.value) != normValue(v) {
					weak = append(weak, Weakening{Parameter: h.name, Hardened: h.value, Value: v})
				}
			}
		}
		set(param{strings.Join(strings.Fields(k), " "), v})
	}

	var b strings.Builder
	b.WriteString("# Generated by cnds. Manual changes are overwritten at the next DC restart.\n[global]\n")
	for _, p := range imposed {
		fmt.Fprintf(&b, "\t%s = %s\n", p.name, p.value)
	}
	for _, p := range final {
		fmt.Fprintf(&b, "\t%s = %s\n", p.name, p.value)
	}
	zone := strings.ToLower(c.Realm)
	fmt.Fprintf(&b, "\n[sysvol]\n\tpath = %s/sysvol\n\tread only = No\n", StateDir)
	fmt.Fprintf(&b, "\n[netlogon]\n\tpath = %s/sysvol/%s/scripts\n\tread only = No\n", StateDir, zone)
	return b.String(), weak, nil
}

func (c Config) validate() error {
	for name, v := range map[string]string{
		"realm": c.Realm, "workgroup": c.Workgroup, "netbios name": c.NetbiosHostName, "registered IP": c.RegisteredIP,
	} {
		if v == "" {
			return fmt.Errorf("%s is empty", name)
		}
	}
	switch c.Profile {
	case ProfileHardened, ProfileCompatible:
	default:
		return fmt.Errorf("unknown security profile %q", c.Profile)
	}
	if err := validateOverrides(c.Overrides); err != nil {
		return err
	}
	for _, f := range c.DNSForwarders {
		if strings.ContainsAny(f, " \t\n\r") || f == "" {
			return fmt.Errorf("invalid DNS forwarder %q", f)
		}
	}
	return nil
}
