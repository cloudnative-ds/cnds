package main

// User-bind validation by Kerberos — the password is never relayed as a simple bind to Samba.
//
//  1. DN -> sAMAccountName: a base search on the presented DN, via the local slapd (the DN is never
//     used verbatim as a Kerberos name).
//  2. AS-REQ with the password: the KDC proves it by pre-authentication.
//  3. Proof the KDC is genuine: a service ticket for OUR account's SPN, decrypted with OUR keytab. Without
//     this, anyone able to spoof the KDC on the network could have any password accepted.
//
// Adapted from a proposed gateway; the DN lookup now goes through the local slapd sidecar instead of a
// direct go-ldap GSSAPI connection (which a Hardened DC rejects on channel binding).

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"

	"github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gokrb5/v8/client"
	krbconfig "github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/types"
)

type bindVerdict int

const (
	verdictOK          bindVerdict = iota
	verdictBadCreds                // unknown or wrong password: same response
	verdictExpired                 // password expired
	verdictLocked                  // account locked or disabled
	verdictUnavailable             // KDC/LDAP unreachable: do not say "wrong password"
)

type userValidator struct {
	cfg       config
	userBase  string
	verifySPN string
	krbConf   *krbconfig.Config
	kt        *keytab.Keytab

	mu     sync.Mutex
	lookup *upstreamConn // service connection reserved for DN resolution
}

func newUserValidator(cfg config) (*userValidator, error) {
	kc, err := krbconfig.Load(cfg.krb5conf)
	if err != nil {
		return nil, fmt.Errorf("krb5.conf: %w", err)
	}
	kt, err := keytab.Load(cfg.keytab)
	if err != nil {
		return nil, fmt.Errorf("keytab: %w", err)
	}
	return &userValidator{
		cfg:       cfg,
		userBase:  strings.ToLower(cfg.userBase),
		verifySPN: cfg.verifySPN,
		krbConf:   kc,
		kt:        kt,
	}, nil
}

// resolve turns a DN into a sAMAccountName, reconnecting once if the service connection dropped.
func (v *userValidator) resolve(dn string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	req := ldap.NewSearchRequest(
		dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 5, false,
		"(&(objectClass=user)(!(objectClass=computer)))",
		[]string{"sAMAccountName"}, nil,
	)
	for attempt := 0; attempt < 2; attempt++ {
		if v.lookup == nil {
			u, err := dialUpstream(v.cfg)
			if err != nil {
				return "", err
			}
			v.lookup = u
		}
		res, err := v.lookup.conn.Search(req)
		if err == nil {
			if len(res.Entries) != 1 {
				return "", nil // not a user
			}
			// LDAP attribute names are case-insensitive, and slapd hands sAMAccountName back upper-cased;
			// go-ldap's GetAttributeValue compares case-sensitively, so match it ourselves.
			for _, a := range res.Entries[0].Attributes {
				if strings.EqualFold(a.Name, "sAMAccountName") && len(a.Values) > 0 {
					return a.Values[0], nil
				}
			}
			return "", nil
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return "", nil
		}
		v.lookup.Close() // transport error: retry once from scratch
		v.lookup = nil
	}
	return "", errors.New("résolution du DN impossible")
}

func (v *userValidator) validate(dn, password string) bindVerdict {
	// An empty-password simple bind is an "unauthenticated" bind in LDAP: refuse explicitly.
	if password == "" || dn == "" {
		return verdictBadCreds
	}
	if !strings.HasSuffix(strings.ToLower(dn), v.userBase) {
		return verdictBadCreds
	}

	sam, err := v.resolve(dn)
	if err != nil {
		log.Printf("user-bind: directory unavailable resolving DN: %v", err)
		return verdictUnavailable
	}
	if sam == "" {
		return verdictBadCreds
	}

	cl := client.NewWithPassword(sam, v.cfg.realm, password, v.krbConf, client.DisablePAFXFAST(true))
	defer cl.Destroy()

	// AS-REQ: this is where the password is proven.
	if err := cl.Login(); err != nil {
		vd := classifyKrbError(err)
		if vd == verdictUnavailable {
			log.Printf("user-bind: AS-REQ transport/config error: %v", err)
		}
		return vd
	}

	// Anti-KDC-spoofing: the ticket for our SPN must decrypt with our keytab. A fake KDC lacks that key.
	tkt, _, err := cl.GetServiceTicket(v.verifySPN)
	if err != nil {
		return verdictUnavailable
	}
	// The keytab key is filed under the account name, not the SPN.
	self := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, v.cfg.principal)
	if err := tkt.DecryptEncPart(v.kt, &self); err != nil {
		return verdictBadCreds
	}
	// The ticket must not merely decrypt — it must name the very user being validated (S-07). An attacker who
	// can impersonate the KDC and holds any domain account can obtain a legitimate service ticket for our SPN
	// (as themselves) and replay it in a forged TGS-REP for someone else: it decrypts with our keytab, but its
	// client name is the attacker, not the target. Comparing CName/CRealm closes that.
	ep := tkt.DecryptedEncPart
	if !ticketNamesUser(ep.CName.NameString, ep.CRealm, sam, v.cfg.realm) {
		log.Printf("user-bind: service ticket names %q@%q, not the validated %q@%q; rejecting",
			strings.Join(ep.CName.NameString, "/"), ep.CRealm, sam, v.cfg.realm)
		return verdictBadCreds
	}
	return verdictOK
}

// ticketNamesUser reports whether a decrypted service ticket's client identity (CName/CRealm) is exactly the
// user being validated. The anti-spoof decrypt only proves the KDC is genuine; this proves the ticket was
// issued FOR this user, not replayed from another account's legitimate ticket (S-07).
func ticketNamesUser(cnameParts []string, cRealm, sam, realm string) bool {
	return len(cnameParts) > 0 &&
		strings.EqualFold(strings.Join(cnameParts, "/"), sam) &&
		strings.EqualFold(cRealm, realm)
}

// classifyKrbError reads the KDC error code from the gokrb5 error text (which wraps the original KRBError).
func classifyKrbError(err error) bindVerdict {
	s := err.Error()
	switch {
	case strings.Contains(s, "KDC_ERR_PREAUTH_FAILED"),
		strings.Contains(s, "KDC_ERR_C_PRINCIPAL_UNKNOWN"),
		strings.Contains(s, "KRB_AP_ERR_BAD_INTEGRITY"):
		return verdictBadCreds
	case strings.Contains(s, "KDC_ERR_KEY_EXPIRED"):
		return verdictExpired
	case strings.Contains(s, "KDC_ERR_CLIENT_REVOKED"):
		return verdictLocked
	default:
		// Network, clock, configuration: not the user's fault.
		return verdictUnavailable
	}
}

// adDiagnostic mirrors Active Directory's message format; Keycloak reads the "data" field to tell expired
// from locked.
func adDiagnostic(v bindVerdict) string {
	code := "52e" // invalid credentials
	switch v {
	case verdictExpired:
		code = "532"
	case verdictLocked:
		code = "775"
	}
	return "80090308: LdapErr: DSID-0C090446, comment: AcceptSecurityContext error, data " + code + ", v2580"
}
