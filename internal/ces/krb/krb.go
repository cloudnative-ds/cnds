// Package krb wires Kerberos/SPNEGO ("Negotiate") authentication onto the CEP/CES endpoints. This is the
// auth mode a domain-joined Windows machine uses for certificate autoenrollment from scratch (it presents a
// service ticket for its machine account), so it is required for the real AD CS-replacement flow. The server
// validates the ticket for HTTP/<ces-dns>@REALM against a keytab provisioned by the in-pod DC agent
// (samba-tool domain exportkeytab) — the operator never holds AD credentials.
package krb

import (
	"encoding/base64"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/jcmturner/goidentity/v6"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/service"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"

	"github.com/cloudnative-ds/cnds/internal/ces/openbao"
)

// LoadKeytab reads a keytab file (the HTTP/<ces-dns>@REALM service keys).
func LoadKeytab(path string) (*keytab.Keytab, error) { return keytab.Load(path) }

// Protect returns middleware enforcing SPNEGO/Kerberos: an unauthenticated request receives a
// 401 WWW-Authenticate: Negotiate challenge; a request carrying a valid service ticket is passed to next.
//
// Windows always embeds its NetBIOS computer name as the ticket's client address (addrtype 20, e.g.
// "WIN-BLGH9ITLAVJ"), not an IP. gokrb5 compares the ticket's client address against the IP of the TCP
// connection, so a NetBIOS name never matches an IP and every Windows client is rejected with
// KRB_AP_ERR_BADADDR (independent of any NAT). Client-address binding is optional (RFC 4120 §3.2.3) and is
// not enforced by MIT/Heimdal/IIS for HTTP SPNEGO. We neutralise it the honest way: read the address the
// ticket itself carries and hand it to gokrb5 as the expected client address, so the check is satisfied
// while the ticket's cryptographic validation (keytab decrypt + authenticator timestamp/replay) is unchanged.
func Protect(kt *keytab.Keytab) func(http.Handler) http.Handler {
	l := log.New(os.Stderr, "spnego: ", log.LstdFlags)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			opts := []func(*service.Settings){service.Logger(l)}
			if info, ok := ticketInfo(kt, r.Header.Get("Authorization")); ok {
				if info.addrOK {
					// gokrb5's handler seeds ClientAddress from the connection IP first, then applies these
					// options, so this overrides it with the ticket's own address and the check passes.
					opts = append(opts, service.ClientAddress(info.addr))
				}
				if info.fqdn != "" {
					// Enrollment subject: the caller's machine FQDN, derived from the keytab-authenticated
					// ticket principal (the machine CEP template is subjectless by design). The request only
					// reaches the signer if the SPNEGO validation below also succeeds, so the name stays
					// bound to a cryptographically verified caller.
					r = r.WithContext(openbao.WithMachineName(r.Context(), info.fqdn))
				}
				if info.name != "" && info.realm != "" {
					// Same cryptographically-bound identity, as sAMAccountName + realm, so the signer can name a
					// USER certificate (CN + UPN SAN) for user-scope templates.
					r = r.WithContext(openbao.WithIdentity(r.Context(), openbao.Identity{Name: info.name, Realm: info.realm, IsMachine: info.isMachine}))
				}
			}
			spnego.SPNEGOKRB5Authenticate(withPACSID(next), kt, opts...).ServeHTTP(w, r)
		})
	}
}

// withPACSID augments the openbao.Identity with the caller's SID, read from the Kerberos PAC that
// SPNEGOKRB5Authenticate has already cryptographically validated (so it is trustworthy). The SID is the user
// account's security identifier = LogonDomainID + "-" + UserID (RID); the Signer stamps it into a logon
// certificate for the KB5014754 strong mapping. Best-effort: no PAC / no prior identity leaves the request
// unchanged.
func withPACSID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gid := goidentity.FromHTTPRequestContext(r); gid != nil {
			if creds, ok := gid.(*credentials.Credentials); ok {
				if ad := creds.GetADCredentials(); ad.LogonDomainID != "" && ad.UserID != 0 {
					if id, ok := openbao.IdentityFromContext(r.Context()); ok {
						id.SID = ad.LogonDomainID + "-" + strconv.Itoa(ad.UserID)
						r = r.WithContext(openbao.WithIdentity(r.Context(), id))
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ticketInfo decrypts the AP-REQ ticket in an "Authorization: Negotiate" header and extracts two things the
// request needs downstream: the first client address it carries (to satisfy gokrb5's optional address check,
// which Windows breaks by embedding a NetBIOS name — addrtype 20 — instead of an IP), and the caller's
// accountFromSAM splits a raw sAMAccountName into its name (trailing '$' stripped) and whether it is a
// machine account (ended in '$'). The type is read BEFORE stripping so the signer can bind a template's
// scope to the account type — a machine must not obtain a user/logon certificate (S-01).
func accountFromSAM(raw string) (name string, isMachine bool) {
	return strings.TrimSuffix(raw, "$"), strings.HasSuffix(raw, "$")
}

// machine FQDN, derived from the ticket's own authenticated principal (sAMAccountName minus the trailing '$',
// plus the realm) to use as the enrollment subject. Best-effort: on a missing header, a parse error, or a
// keytab mismatch it returns ok=false and the request proceeds unchanged — gokrb5 still runs the full
// cryptographic validation, so nothing here is trusted before that check passes.
type ticketData struct {
	addr      types.HostAddress
	addrOK    bool
	fqdn      string
	name      string // sAMAccountName ($-stripped): machine host label or user account, for user-scope subjects
	realm     string // lower-cased Kerberos realm
	isMachine bool   // the authenticated principal's sAMAccountName ended in '$' (machine account)
}

func ticketInfo(kt *keytab.Keytab, authz string) (d ticketData, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if !strings.HasPrefix(authz, "Negotiate ") {
		return d, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(authz, "Negotiate ")))
	if err != nil {
		return d, false
	}
	var st spnego.SPNEGOToken
	if err := st.Unmarshal(raw); err != nil {
		return d, false
	}
	var tok spnego.KRB5Token
	if err := tok.Unmarshal(st.NegTokenInit.MechTokenBytes); err != nil {
		return d, false
	}
	tkt := tok.APReq.Ticket
	if err := tkt.DecryptEncPart(kt, nil); err != nil {
		return d, false
	}
	ep := tkt.DecryptedEncPart
	if len(ep.CAddr) > 0 {
		d.addr = ep.CAddr[0]
		d.addrOK = true
	}
	// Derive the machine FQDN: the principal is the machine account (e.g. "WIN-X$"); its dNSHostName in AD
	// is "<host>.<dns-domain>", which for a standard join equals the sAMAccountName (minus '$') under the
	// lower-cased realm. The host label keeps its ticket casing so the CN matches the account's dNSHostName.
	if len(ep.CName.NameString) > 0 && ep.CRealm != "" {
		host, isMachine := accountFromSAM(ep.CName.NameString[0])
		d.isMachine = isMachine
		if host != "" {
			d.realm = strings.ToLower(ep.CRealm)
			d.name = host // sAMAccountName ($-stripped) — user account for user-scope, host label for machine
			d.fqdn = host + "." + d.realm
		}
	}
	return d, true
}
