// LDAPI reads the local DC directory IN-PROCESS over Samba's privileged ldapi unix socket, replacing the
// slow per-call shell-outs (`samba-tool fsmo show` forks a Python interpreter + opens the DB — ~2.3s/call;
// a burst of those under reconcile churn starves the daemon's LDAP workers, the KDC and DRS replication).
// A persistent LDAP connection to the running daemon is ~160x faster (≈14ms) and, being one connection
// instead of N forked processes, removes the fork-storm by construction.
//
// Authorisation is by the unix-socket peer uid: on the PRIVILEGED socket (<private>/ldap_priv/ldapi) local
// root maps to the DC SYSTEM session. Samba does NOT advertise SASL EXTERNAL there (its
// supportedSASLMechanisms are GSS-SPNEGO/GSSAPI/NTLM), so we issue searches on the peercred-authorised
// connection with NO bind — exactly as `ldbsearch -H ldapi://` does. Local only, no password, no network.
//
// Clean-room / provenance: queries use plain LDAP (RFC 4511 search, RFC 4512 rootDSE) and [MS-ADTS]
// attribute names; the two Samba-specific DNS FSMO role locations were confirmed by observation. No Samba
// GPL source is copied — this is original cloud-native read logic (one persistent connection, idempotent),
// not a samba-tool port.
package directory

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// LDAPI is a lazily-dialed, re-dialing, concurrency-safe LDAP reader for the local DC over ldapi.
type LDAPI struct {
	socketURL string
	timeout   time.Duration
	mu        sync.Mutex
	conn      *ldap.Conn
}

// NewLDAPI builds an LDAPI reader for the DC whose sam.ldb is at samLDBURL (e.g. /var/lib/samba/private/
// sam.ldb); the privileged socket is <private>/ldap_priv/ldapi.
func NewLDAPI(samLDBURL string, timeout time.Duration) *LDAPI {
	priv := filepath.Dir(samLDBURL)
	sock := filepath.Join(priv, "ldap_priv", "ldapi")
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &LDAPI{socketURL: "ldapi://" + url.QueryEscape(sock), timeout: timeout}
}

var (
	sharedLDAPI     *LDAPI
	sharedLDAPIOnce sync.Once
)

// SharedLDAPI returns a process-wide LDAPI reader for the local DC — one persistent connection reused by
// every caller (the agent and the directory controllers), so the whole agent uses a single bounded LDAP
// connection instead of forking a process per read. The sam.ldb URL locates the privileged socket on first
// call; later calls ignore it.
func SharedLDAPI(samLDBURL string) *LDAPI {
	sharedLDAPIOnce.Do(func() { sharedLDAPI = NewLDAPI(samLDBURL, 5*time.Second) })
	return sharedLDAPI
}

func (a *LDAPI) conns() (*ldap.Conn, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conn != nil && !a.conn.IsClosing() {
		return a.conn, nil
	}
	if a.conn != nil {
		_ = a.conn.Close()
		a.conn = nil
	}
	c, err := ldap.DialURL(a.socketURL)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", a.socketURL, err)
	}
	c.SetTimeout(a.timeout)
	a.conn = c
	return c, nil
}

func (a *LDAPI) drop() {
	a.mu.Lock()
	if a.conn != nil {
		_ = a.conn.Close()
		a.conn = nil
	}
	a.mu.Unlock()
}

// Close releases the persistent connection.
func (a *LDAPI) Close() { a.drop() }

var ldapScopes = map[string]int{
	"base": ldap.ScopeBaseObject,
	"one":  ldap.ScopeSingleLevel,
	"sub":  ldap.ScopeWholeSubtree,
}

// Search returns entries in the SAME shape as LDB.Search (DN + lowercased attribute keys), so results are
// interchangeable with the shelled path. A noSuchObject is reported as (nil, nil) — an absent object, not an
// error — matching the agent's tolerance. A connection-level failure drops the connection (so the next call
// re-dials) and returns the error, which lets a caller fall back to the shelled path (e.g. before the daemon
// is serving, during provisioning).
func (a *LDAPI) Search(base, scope, filter string, attrs ...string) ([]Entry, error) {
	c, err := a.conns()
	if err != nil {
		return nil, err
	}
	sc, ok := ldapScopes[scope]
	if !ok {
		return nil, fmt.Errorf("ldapi search: unknown scope %q", scope)
	}
	if filter == "" {
		filter = "(objectClass=*)"
	}
	req := ldap.NewSearchRequest(base, sc, ldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil)
	res, err := c.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, nil
		}
		a.drop() // connection-level problem: force a re-dial next time and let the caller fall back
		return nil, err
	}
	out := make([]Entry, 0, len(res.Entries))
	for _, e := range res.Entries {
		m := make(map[string][]string, len(e.Attributes))
		for _, at := range e.Attributes {
			m[strings.ToLower(at.Name)] = at.Values
		}
		out = append(out, Entry{DN: e.DN, Attrs: m})
	}
	return out, nil
}

func (a *LDAPI) one(base string, attrs ...string) (Entry, bool, error) {
	es, err := a.Search(base, "base", "(objectClass=*)", attrs...)
	if err != nil {
		return Entry{}, false, err
	}
	if len(es) == 0 {
		return Entry{}, false, nil
	}
	return es[0], true, nil
}

// RootDSE naming-context anchors (RFC 4512 §5.1; [MS-ADTS] 3.1.1.3.2.3), so nothing is hard-coded per domain.
// DSServiceName is the DN of THIS DC's own NTDS Settings object (used to read its DSA GUID).
type RootDSE struct {
	Default, Schema, Config, RootDomain, DSServiceName string
}

func (a *LDAPI) RootDSE() (RootDSE, error) {
	e, ok, err := a.one("",
		"defaultNamingContext", "schemaNamingContext", "configurationNamingContext", "rootDomainNamingContext", "dsServiceName")
	if err != nil {
		return RootDSE{}, err
	}
	if !ok {
		return RootDSE{}, fmt.Errorf("ldapi: rootDSE not found")
	}
	return RootDSE{
		Default:       e.First("defaultNamingContext"),
		Schema:        e.First("schemaNamingContext"),
		Config:        e.First("configurationNamingContext"),
		RootDomain:    e.First("rootDomainNamingContext"),
		DSServiceName: e.First("dsServiceName"),
	}, nil
}

// dsaGUID returns this DC's NTDS DSA objectGUID as a Microsoft-formatted GUID string, read from the NTDS
// Settings object named by the rootDSE's dsServiceName. Empty on failure.
func (a *LDAPI) dsaGUID(dsServiceName string) string {
	if dsServiceName == "" {
		return ""
	}
	e, ok, err := a.one(dsServiceName, "objectGUID")
	if err != nil || !ok {
		return ""
	}
	return GUIDString([]byte(e.First("objectGUID")))
}

// --- FSMO (equivalent of `samba-tool fsmo show`) ---

// FSMOMap reads fSMORoleOwner on the five classic FSMO NC heads plus the two Samba DNS application-partition
// roles, and returns short-role -> owning server CN. The owner is the server CN component of the holder's
// NTDS Settings DN. Missing DNS partitions are skipped (optional). Keys match agent.FSMORoleShort values.
// [MS-ADTS] 3.1.1.1.11 / 6.1.5.1 for the classic roles; the DNS roles' layout is Samba/Windows-specific.
func (a *LDAPI) FSMOMap() (map[string]string, error) {
	r, err := a.RootDSE()
	if err != nil {
		return nil, err
	}
	type loc struct {
		role, dn string
		optional bool
	}
	locs := []loc{
		{"schema", r.Schema, false},
		{"naming", "CN=Partitions," + r.Config, false},
		{"pdc", r.Default, false},
		{"rid", "CN=RID Manager$,CN=System," + r.Default, false},
		{"infrastructure", "CN=Infrastructure," + r.Default, false},
		{"domaindns", "CN=Infrastructure,DC=DomainDnsZones," + r.Default, true},
		{"forestdns", "CN=Infrastructure,DC=ForestDnsZones," + r.RootDomain, true},
	}
	out := make(map[string]string, len(locs))
	for _, l := range locs {
		if l.dn == "" {
			if l.optional {
				continue
			}
			return nil, fmt.Errorf("ldapi fsmo: empty NC for role %s", l.role)
		}
		e, ok, err := a.one(l.dn, "fSMORoleOwner")
		if err != nil {
			return nil, fmt.Errorf("ldapi fsmo %s: %w", l.role, err)
		}
		if !ok {
			if l.optional {
				continue
			}
			return nil, fmt.Errorf("ldapi fsmo %s: object %s not found", l.role, l.dn)
		}
		owner := e.First("fSMORoleOwner")
		if owner == "" {
			if l.optional {
				continue
			}
			continue // empty mid-transfer: leave unknown rather than error
		}
		out[l.role] = ntdsServerCN(owner)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("ldapi fsmo: no role owners found")
	}
	return out, nil
}

// ntdsServerCN extracts the server CN from an fSMORoleOwner value (the DN of the NTDS Settings object,
// "CN=NTDS Settings,CN=<server>,CN=Servers,..."): the component right after "CN=NTDS Settings".
func ntdsServerCN(ntdsDN string) string {
	parts := SplitDN(ntdsDN)
	if len(parts) >= 2 {
		return strings.TrimPrefix(strings.TrimSpace(parts[1]), "CN=")
	}
	return ""
}

// SplitDN splits a DN on unescaped commas (RFC 4514 §4).
func SplitDN(dn string) []string {
	var parts []string
	var cur strings.Builder
	esc := false
	for _, r := range dn {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\':
			cur.WriteRune(r)
			esc = true
		case r == ',':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(parts, cur.String())
}

// --- Functional levels (equivalent of `samba-tool domain level show`) ---

// behaviorVersionLabel maps msDS-Behavior-Version to the label the operator uses ([MS-ADTS] 6.1.4.4).
func behaviorVersionLabel(v int) string {
	switch v {
	case 0:
		return "2000"
	case 2:
		return "2003"
	case 3:
		return "2008"
	case 4:
		return "2008_R2"
	case 5:
		return "2012"
	case 6:
		return "2012_R2"
	case 7:
		return "2016"
	default:
		return strconv.Itoa(v)
	}
}

// DomainLevels returns the domain, forest and lowest-DC functional-level labels, read from
// msDS-Behavior-Version on the domain NC head, CN=Partitions,<config> and the minimum over all nTDSDSA
// objects ([MS-ADTS] 6.1.4.1-6.1.4.3).
func (a *LDAPI) DomainLevels() (domain, forest, lowestDC string, err error) {
	r, err := a.RootDSE()
	if err != nil {
		return "", "", "", err
	}
	readV := func(dn string) (int, error) {
		e, ok, err := a.one(dn, "msDS-Behavior-Version")
		if err != nil || !ok {
			return 0, err
		}
		v, _ := strconv.Atoi(e.First("msDS-Behavior-Version"))
		return v, nil
	}
	dv, err := readV(r.Default)
	if err != nil {
		return "", "", "", err
	}
	fv, err := readV("CN=Partitions," + r.Config)
	if err != nil {
		return "", "", "", err
	}
	// lowest DC: min msDS-Behavior-Version over every NTDS Settings object in the forest.
	dcs, err := a.Search("CN=Sites,"+r.Config, "sub", "(objectClass=nTDSDSA)", "msDS-Behavior-Version")
	if err != nil {
		return "", "", "", err
	}
	low := dv
	first := true
	for _, e := range dcs {
		v, convErr := strconv.Atoi(e.First("msDS-Behavior-Version"))
		if convErr != nil {
			continue
		}
		if first || v < low {
			low, first = v, false
		}
	}
	return behaviorVersionLabel(dv), behaviorVersionLabel(fv), behaviorVersionLabel(low), nil
}

// --- Trusts (equivalent of the `samba-tool domain trust list` realm check) ---

// TrustPartners returns the trustPartner (realm) of every trustedDomain object under CN=System ([MS-ADTS]
// 6.1.6). The agent only needs "does a trust to <realm> exist", so a slice of partners is enough.
func (a *LDAPI) TrustPartners() ([]string, error) {
	r, err := a.RootDSE()
	if err != nil {
		return nil, err
	}
	es, err := a.Search("CN=System,"+r.Default, "one", "(objectClass=trustedDomain)", "trustPartner")
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(es))
	for _, e := range es {
		if p := e.First("trustPartner"); p != "" {
			out = append(out, p)
		}
	}
	return out, nil
}
