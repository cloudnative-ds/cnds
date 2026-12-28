// ldapgw-front : the thin Go front of the federation gateway (roadmap V13, topology T2).
//
// Keycloak binds here on :3389. This front does two things slapd alone cannot:
//   - service bind (Keycloak's own credential): verified locally, then a connection to the LOCAL slapd
//     (127.0.0.1) is opened and Search is relayed to it. slapd carries the search upstream to Samba in
//     SASL/GSSAPI on plain 389 (validated: Cyrus negotiates a security layer, no TLS/channel-binding).
//   - user bind (Keycloak validating a user's password): NOT proxied as a simple bind — Samba Hardened
//     rejects those (require strong auth). Instead the password is proven by a Kerberos AS-REQ against the
//     KDC (see userbind.go), which is insensitive to LDAP hardening.
//
// Why a go-ldap GSSAPI bind straight to Samba is NOT used here: tested against a Hardened DC it fails with
// LDAP code 49 / data 35b (SEC_E_BAD_BINDINGS) — go-ldap emits no LDAP channel-binding token over LDAPS,
// and no security layer over 389. slapd (Cyrus SASL) is therefore the upstream for search.
//
// Read-only by construction: only Bind and Search are routed; Add/Modify/Delete get gldap's default
// unwillingToPerform. Design adapted from a proposed single-binary gateway, with the upstream transport
// changed from LDAPS/GSSAPI to the local slapd sidecar.
package main

import (
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"

	"github.com/go-ldap/ldap/v3"
	"github.com/jimlambrt/gldap"
)

type config struct {
	listen        string // :3389 — the port Keycloak connects to
	localDN       string // DN Keycloak presents as its service bind
	localPass     string // local secret, unrelated to AD
	slapdURL      string // ldap://127.0.0.1:1389 — the local slapd sidecar
	slapdBindDN   string // slapd rootdn
	slapdBindPass string // slapd rootpw
	userBase      string // suffix under which a user DN is accepted for login
	principal     string // service account sAMAccountName (for the AS-REQ anti-spoof keytab)
	realm         string // CORP.CNDS.TEST
	keytab        string
	krb5conf      string
	verifySPN     string // an SPN of the service account, used to prove the KDC is genuine
	tlsCert       string // PEM cert file; the front serves LDAPS only (no cleartext, no StartTLS) — S-02
	tlsKey        string // PEM key file
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("variable %s manquante", k)
	}
	return v
}

func loadConfig() config {
	return config{
		listen:        mustEnv("GW_LISTEN"),
		localDN:       mustEnv("GW_LOCAL_BIND_DN"),
		localPass:     mustEnv("GW_LOCAL_BIND_PASSWORD"),
		slapdURL:      mustEnv("GW_SLAPD_URL"),
		slapdBindDN:   mustEnv("GW_SLAPD_BIND_DN"),
		slapdBindPass: mustEnv("GW_SLAPD_BIND_PASSWORD"),
		userBase:      mustEnv("GW_USER_BASE_DN"),
		principal:     mustEnv("GW_KRB_PRINCIPAL"),
		realm:         mustEnv("GW_KRB_REALM"),
		keytab:        mustEnv("GW_KEYTAB"),
		krb5conf:      mustEnv("GW_KRB5_CONF"),
		verifySPN:     mustEnv("GW_VERIFY_SPN"),
		tlsCert:       mustEnv("GW_TLS_CERT"),
		tlsKey:        mustEnv("GW_TLS_KEY"),
	}
}

// upstreamConn is a simple-bound connection to the local slapd sidecar.
type upstreamConn struct {
	conn *ldap.Conn
	mu   sync.Mutex // one search at a time per client connection
}

func (u *upstreamConn) Close() {
	if u.conn != nil {
		_ = u.conn.Close()
	}
}

func dialUpstream(cfg config) (*upstreamConn, error) {
	conn, err := ldap.DialURL(cfg.slapdURL)
	if err != nil {
		return nil, fmt.Errorf("connexion slapd: %w", err)
	}
	if err := conn.Bind(cfg.slapdBindDN, cfg.slapdBindPass); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("bind slapd: %w", err)
	}
	return &upstreamConn{conn: conn}, nil
}

type gateway struct {
	cfg   config
	mu    sync.Mutex
	conns map[int]*upstreamConn
	users *userValidator
}

func (g *gateway) get(id int) *upstreamConn {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.conns[id]
}

func (g *gateway) drop(id int) {
	g.mu.Lock()
	u := g.conns[id]
	delete(g.conns, id)
	g.mu.Unlock()
	if u != nil {
		u.Close()
	}
}

func (g *gateway) handleBind(w *gldap.ResponseWriter, r *gldap.Request) {
	resp := r.NewBindResponse(gldap.WithResponseCode(gldap.ResultInvalidCredentials))
	defer func() { _ = w.Write(resp) }()

	m, err := r.GetSimpleBindMessage()
	if err != nil {
		return
	}

	// Local, constant-time check: is this Keycloak's service credential?
	dnOK := subtle.ConstantTimeCompare([]byte(strings.ToLower(m.UserName)), []byte(strings.ToLower(g.cfg.localDN)))
	pwOK := subtle.ConstantTimeCompare([]byte(m.Password), []byte(g.cfg.localPass))
	if dnOK&pwOK != 1 {
		// Not the service account: a user bind (Keycloak validating a password). Prove it by Kerberos.
		// This client connection gets NO upstream connection — it can only ever get a yes or no.
		g.drop(r.ConnectionID())
		switch v := g.users.validate(m.UserName, string(m.Password)); v {
		case verdictOK:
			resp = r.NewBindResponse(gldap.WithResponseCode(gldap.ResultSuccess))
		case verdictUnavailable:
			resp = r.NewBindResponse(gldap.WithResponseCode(gldap.ResultUnavailable))
		default:
			resp = r.NewBindResponse(
				gldap.WithResponseCode(gldap.ResultInvalidCredentials),
				gldap.WithDiagnosticMessage(adDiagnostic(v)),
			)
		}
		return
	}

	// Service bind: (re)open the connection to the local slapd and relay searches on it.
	g.drop(r.ConnectionID())
	u, err := dialUpstream(g.cfg)
	if err != nil {
		log.Printf("conn %d: slapd indisponible: %v", r.ConnectionID(), err)
		resp = r.NewBindResponse(
			gldap.WithResponseCode(gldap.ResultUnavailable),
			gldap.WithDiagnosticMessage("upstream bind failed"),
		)
		return
	}
	g.mu.Lock()
	g.conns[r.ConnectionID()] = u
	g.mu.Unlock()
	resp = r.NewBindResponse(gldap.WithResponseCode(gldap.ResultSuccess))
}

func (g *gateway) handleSearch(w *gldap.ResponseWriter, r *gldap.Request) {
	done := r.NewSearchDoneResponse(gldap.WithResponseCode(gldap.ResultOperationsError))
	defer func() { _ = w.Write(done) }()

	u := g.get(r.ConnectionID())
	if u == nil { // no prior service bind: no anonymous search
		done = r.NewSearchDoneResponse(gldap.WithResponseCode(gldap.ResultInsufficientAccessRights))
		return
	}
	m, err := r.GetSearchMessage()
	if err != nil {
		done = r.NewSearchDoneResponse(gldap.WithResponseCode(gldap.ResultProtocolError))
		return
	}

	// Relay only the paging control (Keycloak uses it to sync). Any other critical control is dropped.
	var controls []ldap.Control
	for _, c := range m.Controls {
		if p, ok := c.(*gldap.ControlPaging); ok {
			up := ldap.NewControlPaging(p.PagingSize)
			up.SetCookie(p.Cookie)
			controls = append(controls, up)
		}
	}

	req := ldap.NewSearchRequest(
		m.BaseDN, int(m.Scope), m.DerefAliases,
		int(m.SizeLimit), int(m.TimeLimit), m.TypesOnly,
		m.Filter, m.Attributes, controls,
	)

	u.mu.Lock()
	res, err := u.conn.Search(req)
	u.mu.Unlock()

	code := gldap.ResultSuccess
	if err != nil {
		var le *ldap.Error
		if !errors.As(err, &le) || res == nil {
			log.Printf("conn %d: recherche slapd: %v", r.ConnectionID(), err)
			done = r.NewSearchDoneResponse(gldap.WithResponseCode(gldap.ResultUnavailable))
			return
		}
		code = int(le.ResultCode) // e.g. sizeLimitExceeded: partial result + relayed code
	}

	for _, e := range res.Entries {
		entry := r.NewSearchResponseEntry(e.DN)
		for _, a := range e.Attributes {
			// ByteValues, not Values: objectGUID/objectSid etc. are binary and must pass unaltered.
			vals := make([]string, len(a.ByteValues))
			for i, b := range a.ByteValues {
				vals[i] = string(b)
			}
			entry.AddAttribute(a.Name, vals)
		}
		if err := w.Write(entry); err != nil {
			return
		}
	}

	done = r.NewSearchDoneResponse(gldap.WithResponseCode(code))
	if c := ldap.FindControl(res.Controls, ldap.ControlTypePaging); c != nil {
		if p, ok := c.(*ldap.ControlPaging); ok {
			back, _ := gldap.NewControlPaging(p.PagingSize)
			back.SetCookie(p.Cookie)
			done.SetControls(back)
		}
	}
}

func main() {
	cfg := loadConfig()
	g := &gateway{cfg: cfg, conns: map[int]*upstreamConn{}}

	// Startup self-test: the local slapd answers a service bind.
	probe, err := dialUpstream(cfg)
	if err != nil {
		log.Fatalf("auto-test slapd: %v", err)
	}
	probe.Close()

	g.users, err = newUserValidator(cfg)
	if err != nil {
		log.Fatal(err)
	}

	srv, err := gldap.NewServer(gldap.WithOnClose(g.drop))
	if err != nil {
		log.Fatal(err)
	}
	mux, err := gldap.NewMux()
	if err != nil {
		log.Fatal(err)
	}
	if err := mux.Bind(g.handleBind); err != nil {
		log.Fatal(err)
	}
	if err := mux.Search(g.handleSearch); err != nil {
		log.Fatal(err)
	}
	if err := srv.Router(mux); err != nil {
		log.Fatal(err)
	}
	// LDAPS only (S-02): the front terminates TLS; no cleartext listener and no StartTLS, so a client cannot
	// send a bind before the handshake. GetCertificate reloads the cert from disk on each handshake, so a
	// cert-manager renewal of the mounted Secret is served without recreating the pod.
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, err := tls.LoadX509KeyPair(cfg.tlsCert, cfg.tlsKey)
			if err != nil {
				return nil, err
			}
			return &c, nil
		},
	}
	log.Printf("ldapgw-front: écoute LDAPS %s, slapd amont %s", cfg.listen, cfg.slapdURL)
	log.Fatal(srv.Run(cfg.listen, gldap.WithTLSConfig(tlsCfg)))
}
