// ces-server is the cnds Certificate Enrollment Web Services server: it exposes MS-XCEP (CEP) and
// MS-WSTEP (CES) using go-ces, backed by an existing OpenBao/Vault PKI. The operator
// deploys it per SambaCertEnrollment; it is a replacement for AD CS autoenrollment.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Exonical/go-ces/pkg/auth"
	"github.com/Exonical/go-ces/pkg/cep"
	"github.com/Exonical/go-ces/pkg/ces"

	"github.com/cloudnative-ds/cnds/internal/ces/krb"
	"github.com/cloudnative-ds/cnds/internal/ces/openbao"
	"github.com/cloudnative-ds/cnds/internal/pkinit"
)

const maxRequestBytes = 256 << 10 // CEP/CES messages are small; cap hostile bodies

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	addr := flag.String("addr", envOr("CES_LISTEN_ADDR", ":8443"), "listen address")
	metricsAddr := flag.String("metrics-addr", envOr("CES_METRICS_ADDR", ":9100"), "plain-HTTP address for /metrics (Prometheus); empty disables")
	tlsCert := flag.String("tls-cert", envOr("CES_TLS_CERT", ""), "server TLS certificate (PEM)")
	tlsKey := flag.String("tls-key", envOr("CES_TLS_KEY", ""), "server TLS key (PEM)")
	clientCA := flag.String("client-ca", envOr("CES_CLIENT_CA", ""), "CA bundle to verify client certs (mTLS)")
	baoAddr := flag.String("bao-addr", envOr("BAO_ADDR", ""), "OpenBao/Vault base URL")
	baoMount := flag.String("bao-mount", envOr("BAO_MOUNT", "pki"), "PKI mount path")
	signPath := flag.String("sign-path", envOr("BAO_SIGN_PATH", "sign"), "PKI sign verb: sign | cel/sign (CEL roles add the MS cert-template extension so Windows autoenroll is idempotent)")
	baoTokenFile := flag.String("bao-token-file", envOr("BAO_TOKEN_FILE", ""), "file holding the OpenBao token")
	baoAuth := flag.String("bao-auth", envOr("BAO_AUTH", "token"), "OpenBao auth for the RUNTIME signer: token (static --bao-token-file/BAO_TOKEN) | kubernetes (log in with the pod ServiceAccount JWT for a short-lived token, nothing long-lived at rest). Init/Job modes always use a static token.")
	baoK8sRole := flag.String("bao-k8s-role", envOr("BAO_K8S_ROLE", ""), "OpenBao kubernetes auth role bound to this pod's ServiceAccount (--bao-auth=kubernetes)")
	baoK8sPath := flag.String("bao-k8s-path", envOr("BAO_K8S_PATH", "kubernetes"), "OpenBao kubernetes auth mount path (--bao-auth=kubernetes)")
	baoK8sJWT := flag.String("bao-k8s-jwt-file", envOr("BAO_K8S_JWT_FILE", openbao.DefaultSATokenFile), "pod ServiceAccount token file (--bao-auth=kubernetes)")
	templates := flag.String("templates", envOr("CES_TEMPLATES", "server"), "comma-separated template names (= PKI roles)")
	cesURL := flag.String("ces-url", envOr("CES_ADVERTISED_URL", ""), "CES URI advertised in CEP policy")
	policyID := flag.String("policy-id", envOr("CES_POLICY_ID", ""), "response-level policy id (GUID matching the autoenroll GPO PolicyServer)")
	authMode := flag.String("auth", envOr("CES_AUTH", "mtls"), "auth mode: mtls | kerberos | none")
	keytabFile := flag.String("keytab", envOr("CES_KEYTAB", ""), "keytab for HTTP/<ces-dns>@REALM (auth=kerberos)")
	insecureNoAuth := flag.Bool("insecure-no-auth", false, "allow auth=none (DEV/TEST ONLY)")
	certValidity := flag.Int64("cert-validity-seconds", 0, "issued-cert lifetime (CEP + CEL, kept in sync); 0 = default")
	certRenewal := flag.Int64("cert-renewal-seconds", 0, "renewal window before expiry advertised in CEP; 0 = default")
	cdpURL := flag.String("cdp-url", envOr("BAO_CDP_URL", ""), "client-reachable CRL URL (e.g. http://pki:8200/v1/<mount>/crl) embedded as a distribution point in issued certs; in provisioning mode also enables CRL auto-rebuild on the mount. Empty = no distribution point")
	ocspURL := flag.String("ocsp-url", envOr("BAO_OCSP_URL", ""), "client-reachable OCSP responder URL (e.g. http://pki:8200/v1/<mount>/ocsp) embedded as an Authority Information Access (id-ad-ocsp) extension in issued certs. Empty = no AIA")
	ensureCELRoles := flag.Bool("ensure-cel-roles", false, "provisioning mode: create/update the CEL PKI role for each template then exit — run as an init container with a PROVISION token (write on <mount>/cel/roles/* and <mount>/config/*), not the sign-only runtime token")
	enrollKDC := flag.Bool("enroll-kdc", false, "provisioning mode: enroll a CA-signed KDC PKINIT cert via <mount>/cel/sign/<kdc-role>, write kdc.crt (chain) + kdc.key to --out-dir, then exit. Run as a DC init container; the agent consumes the cert")
	kdcRealm := flag.String("kdc-realm", "", "Kerberos realm for the KDC cert (--enroll-kdc)")
	kdcCN := flag.String("kdc-cn", "", "KDC certificate CN / dNSName = the DC FQDN (--enroll-kdc)")
	kdcRole := flag.String("kdc-role", envOr("BAO_KDC_ROLE", "kdc"), "CEL sign role that issues KDC certs (--enroll-kdc)")
	kdcOutDir := flag.String("out-dir", "", "directory to write kdc.crt/kdc.key (--enroll-kdc)")
	revoke := flag.Bool("revoke", false, "provisioning mode: revoke a certificate by serial via <mount>/revoke, then exit. Run as a short-lived Job with a revoke-scoped token (the operator controller never talks to OpenBao)")
	revokeSerial := flag.String("revoke-serial", "", "certificate serial number to revoke (--revoke), OpenBao colon-hex form (e.g. 3f:2a:...)")
	debugWire := flag.Bool("debug-wire", false, "log full CEP/CES request & response bodies (DEBUG: verbose, prints CSRs/certs) — off in production")
	logEnrollments := flag.Bool("log-enrollments", envOr("CES_LOG_ENROLLMENTS", "") == "1", "log one line per successful enrollment (template/role/CN); off by default (Q-16) — a denied enrollment is always logged")
	flag.Parse()

	if *baoAddr == "" {
		log.Fatal("ces-server: --bao-addr is required")
	}
	token := os.Getenv("BAO_TOKEN")
	if *baoTokenFile != "" {
		b, err := os.ReadFile(*baoTokenFile)
		if err != nil {
			log.Fatalf("ces-server: read token file: %v", err)
		}
		token = strings.TrimSpace(string(b))
	}
	k8sAuth := *baoAuth == "kubernetes"
	provMode := *ensureCELRoles || *enrollKDC || *revoke
	// The static token is required for the init/Job modes (they call OpenBao with it directly) and for the
	// runtime signer under token-auth. Under kubernetes-auth the runtime signer gets its token by logging in
	// with the pod ServiceAccount, so no static token is needed there.
	if token == "" && (provMode || !k8sAuth) {
		log.Fatal("ces-server: no OpenBao token (--bao-token-file or BAO_TOKEN)")
	}
	if k8sAuth && !provMode && *baoK8sRole == "" {
		log.Fatal("ces-server: --bao-auth=kubernetes requires --bao-k8s-role")
	}

	// --templates is a comma-separated list of "name=role[:scope]" (bare "name" means name==role; scope is
	// "machine" by default, or "user" for per-user autoenrollment templates).
	var tmpls []openbao.Template
	templateRoles := map[string]string{}
	templateKinds := map[string]string{}
	templateIssuers := map[string]string{} // name -> OpenBao issuer (empty = "default")
	defaultRole := ""
	for e := range strings.SplitSeq(*templates, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		name, role, ok := strings.Cut(e, "=")
		if !ok {
			role = name
		}
		name, role = strings.TrimSpace(name), strings.TrimSpace(role)
		// role spec is "role[:scope[:issuer]]" — scope defaults to "machine", issuer to "default".
		// A per-template issuer lets the logon template sign with a dedicated CA (only that CA in NTAuth
		// and the KDC anchors), so other templates' certs cannot be used for PKINIT logon.
		kind := "machine"
		issuer := ""
		if r, rest, hasScope := strings.Cut(role, ":"); hasScope {
			role = strings.TrimSpace(r)
			if s, iss, hasIssuer := strings.Cut(rest, ":"); hasIssuer {
				kind, issuer = strings.TrimSpace(s), strings.TrimSpace(iss)
			} else {
				kind = strings.TrimSpace(rest)
			}
		}
		tmpls = append(tmpls, openbao.Template{Name: name, PolicyID: openbao.TemplateOID(name), Kind: kind})
		templateRoles[name] = role
		templateKinds[name] = kind
		templateIssuers[name] = issuer
		if defaultRole == "" {
			defaultRole = role
		}
	}

	// The cert profile (validity + renewal) is the single source shared by the CEP policy and the CEL role,
	// so what Windows is told matches what gets issued. Flags override the operator defaults (e.g. a short
	// validity to exercise renewal).
	profile := openbao.DefaultCertProfile
	if *certValidity > 0 {
		profile.ValiditySeconds = *certValidity
	}
	if *certRenewal > 0 {
		profile.RenewalSeconds = *certRenewal
	}
	// CDPURL is baked as a cRLDistributionPoints extension into every issued cert (via the CEL role), so
	// Windows can check revocation. It must be reachable by the enrolled machines (not the in-cluster bao addr).
	profile.CDPURL = *cdpURL
	profile.OCSPURL = *ocspURL

	// Provisioning mode (init container): ensure the CEL issuance role for each template, then exit. Uses the
	// provision token mounted here; the runtime container that follows holds only the sign-only token.
	if *ensureCELRoles {
		// Make the CRL usable by clients (auto-rebuild + advertised URL) before the roles that reference it.
		// Best-effort: the mount's CRL config is bootstrap territory ("the operator never creates the mount")
		// and the provision token may be scoped to cel/roles/* only. A failure here (e.g. 403 on config/*) must
		// NOT block enrollment — it is logged, and the CDP baked into each cert (below) is the critical part;
		// auto-rebuild can be set out-of-band. Grant the provision token write on <mount>/config/* to have the
		// operator manage it.
		if *cdpURL != "" {
			if err := openbao.EnsureCRLConfig(context.Background(), nil, *baoAddr, token, *baoMount, *cdpURL); err != nil {
				log.Printf("ces-server: WARNING: could not set CRL config (auto-rebuild/urls) — set it out-of-band or grant the provision token %s/config/*: %v", *baoMount, err)
			} else {
				log.Printf("ces-server: ensured CRL config (auto-rebuild + distribution point %s)", *cdpURL)
			}
		}
		for name, role := range templateRoles {
			rp := profile
			rp.IssuerRef = templateIssuers[name] // per-template issuer (empty => "default")
			if err := openbao.EnsureCELRole(context.Background(), nil, *baoAddr, token, *baoMount, role, name, templateKinds[name], rp); err != nil {
				log.Fatalf("ces-server: ensure CEL role %q (template %q): %v", role, name, err)
			}
			issuerLog := templateIssuers[name]
			if issuerLog == "" {
				issuerLog = "default"
			}
			log.Printf("ces-server: ensured CEL role %q for template %q (issuer %q)", role, name, issuerLog)
		}
		log.Print("ces-server: CEL roles ensured; exiting (provisioning mode)")
		return
	}

	// Enroller mode (DC init container): obtain a CA-signed KDC certificate from OpenBao and drop it where the
	// agent expects it. The agent never holds the sign token; kubelet mounts it here only.
	if *enrollKDC {
		if *kdcRealm == "" || *kdcCN == "" || *kdcOutDir == "" {
			log.Fatal("ces-server: --enroll-kdc requires --kdc-realm, --kdc-cn and --out-dir")
		}
		keyPEM, csrPEM, sanDER, err := pkinit.KDCKeyAndCSR(*kdcRealm, *kdcCN)
		if err != nil {
			log.Fatalf("ces-server: build KDC key/CSR: %v", err)
		}
		certPEM, caPEM, err := openbao.SignCEL(context.Background(), nil, *baoAddr, token, *baoMount, *kdcRole, *kdcCN, csrPEM, sanDER)
		if err != nil {
			log.Fatalf("ces-server: enroll KDC cert: %v", err)
		}
		if err := os.MkdirAll(*kdcOutDir, 0o755); err != nil {
			log.Fatalf("ces-server: out-dir: %v", err)
		}
		chain := certPEM
		if !strings.HasSuffix(chain, "\n") {
			chain += "\n"
		}
		chain += caPEM
		if err := os.WriteFile(filepath.Join(*kdcOutDir, "kdc.key"), keyPEM, 0o600); err != nil {
			log.Fatalf("ces-server: write kdc.key: %v", err)
		}
		if err := os.WriteFile(filepath.Join(*kdcOutDir, "kdc.crt"), []byte(chain), 0o644); err != nil { // #nosec G703 -- output path under the operator-set --kdc-out-dir flag
			log.Fatalf("ces-server: write kdc.crt: %v", err)
		}
		log.Printf("ces-server: enrolled KDC cert for %s (realm %s) via role %q -> %s", *kdcCN, *kdcRealm, *kdcRole, *kdcOutDir)
		// The DC agent fetches the client-cert (logon) issuer CRLs itself (one file + one pkinit_revoke directive
		// per issuer) from the OpenBao URLs in its bootstrap — so the KDC refuses a revoked logon cert. Not done
		// here (this init only enrolls the KDC cert).
		return
	}

	// Revoke mode (short-lived Job): mark one certificate revoked by serial, then exit. OpenBao regenerates the
	// CRL (auto_rebuild), so the cRLDistributionPoint already baked into the cert surfaces the revocation to
	// clients. Runs with a revoke-scoped token, never the sign-only runtime token.
	if *revoke {
		if *revokeSerial == "" {
			log.Fatal("ces-server: --revoke requires --revoke-serial")
		}
		rt, err := openbao.Revoke(context.Background(), nil, *baoAddr, token, *baoMount, *revokeSerial)
		if err != nil {
			log.Fatalf("ces-server: revoke %s: %v", *revokeSerial, err)
		}
		if rt == "" {
			log.Printf("ces-server: revoked (or already revoked) serial %s on mount %s", *revokeSerial, *baoMount)
		} else {
			log.Printf("ces-server: revoked serial %s on mount %s at %s", *revokeSerial, *baoMount, rt)
		}
		// Force a full CRL rebuild so the revocation is visible to clients immediately. With auto_rebuild on,
		// OpenBao does not rebuild on revoke, so without this the revocation only appears at the next periodic
		// rebuild. Best-effort: the revocation itself already succeeded; a failure here (e.g. the token lacks
		// crl/rotate, or delta CRLs are used instead) must not fail the Job.
		if err := openbao.RotateCRL(context.Background(), nil, *baoAddr, token, *baoMount); err != nil {
			log.Printf("ces-server: WARNING: revocation recorded but CRL not rotated (clients see it only at the next rebuild) — grant the revoke token read on %s/crl/rotate, or enable delta CRLs: %v", *baoMount, err)
		} else {
			log.Printf("ces-server: CRL rotated; revocation is now published")
		}
		return
	}

	sigCfg := openbao.Config{Addr: *baoAddr, Token: token, Mount: *baoMount, SignPath: *signPath, TemplateRoles: templateRoles, TemplateKinds: templateKinds, DefaultRole: defaultRole, LogEnrollments: *logEnrollments}
	if k8sAuth {
		// Short-lived token via the pod ServiceAccount: no long-lived OpenBao token mounted in the runtime pod.
		src := openbao.NewK8sTokenSource(openbao.K8sAuthConfig{Addr: *baoAddr, Path: *baoK8sPath, Role: *baoK8sRole, JWTFile: *baoK8sJWT})
		if _, err := src.Token(context.Background()); err != nil {
			log.Fatalf("ces-server: kubernetes auth login (role %q): %v", *baoK8sRole, err)
		}
		sigCfg.Token = ""
		sigCfg.TokenFn = src.Token
		log.Printf("ces-server: OpenBao auth=kubernetes (role %q, path %q) — short-lived token, none at rest", *baoK8sRole, *baoK8sPath)
	}
	signer := openbao.NewSigner(sigCfg)
	var cesURIs []string
	if *cesURL != "" {
		cesURIs = []string{*cesURL}
	}
	policy := openbao.NewPolicyProvider(openbao.PolicyConfig{Templates: tmpls, CESURIs: cesURIs, CAName: "cnds CA", PolicyID: *policyID, Profile: profile}, signer)

	// protect wraps a handler with the chosen authentication (one mode per deployment). mtls/none use the
	// go-ces Authenticator middleware; kerberos uses gokrb5's SPNEGO handler, which drives the
	// 401 WWW-Authenticate: Negotiate handshake Windows needs for machine autoenrollment.
	var protect func(http.Handler) http.Handler
	switch *authMode {
	case "mtls":
		protect = func(h http.Handler) http.Handler { return auth.Middleware(&auth.TLSClientCertAuthenticator{}, h) }
	case "kerberos":
		if *keytabFile == "" {
			log.Fatal("ces-server: --keytab is required for auth=kerberos")
		}
		kt, err := krb.LoadKeytab(*keytabFile)
		if err != nil {
			log.Fatalf("ces-server: load keytab: %v", err)
		}
		protect = krb.Protect(kt)
	case "none":
		if !*insecureNoAuth {
			log.Fatal("ces-server: auth=none requires --insecure-no-auth (DEV/TEST ONLY)")
		}
		log.Print("ces-server: WARNING auth=none — no client authentication (dev/test only)")
		protect = func(h http.Handler) http.Handler { return auth.Middleware(&auth.NoOpAuthenticator{}, h) }
	default:
		log.Fatalf("ces-server: unknown --auth %q", *authMode)
	}

	var cepInner http.Handler = cep.NewHandler(policy)
	var cesInner http.Handler = ces.NewHandler(signer)
	if *debugWire {
		cepInner = logResp("CEP", cepInner)
		cesInner = logReq("CES", logResp("CES", cesInner))
	}
	// Count enrollments AFTER auth (inside protect), so cnds_ces_enroll_* reflect real post-auth outcomes,
	// not the 401 legs of the Negotiate handshake. Metrics are served on a separate plain-HTTP port below.
	metrics := &cesMetrics{tlsCertPath: *tlsCert}
	cepH := limitBody(protect(metrics.count("CEP", cepInner)))
	cesH := limitBody(protect(metrics.count("CES", cesInner)))
	if *metricsAddr != "" {
		mmux := http.NewServeMux()
		mmux.Handle("/metrics", metrics.handler())
		msrv := &http.Server{Addr: *metricsAddr, Handler: mmux, ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := msrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("ces-server: metrics listener on %s: %v", *metricsAddr, err)
			}
		}()
		log.Printf("ces-server: /metrics on %s (plain HTTP)", *metricsAddr)
	}
	mux := http.NewServeMux()
	for _, p := range []string{"/CEP", "/CEP/service.svc/CEP"} {
		mux.Handle(p, cepH)
	}
	for _, p := range []string{"/CES", "/CES/service.svc/CES"} {
		mux.Handle(p, cesH)
	}
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if *clientCA != "" && *authMode == "mtls" {
		pem, err := os.ReadFile(*clientCA)
		if err != nil {
			log.Fatalf("ces-server: read client CA: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			log.Fatal("ces-server: no certs in client CA bundle")
		}
		srv.TLSConfig = &tls.Config{ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	}

	log.Printf("ces-server on %s (auth=%s, bao=%s mount=%s, templates=%s)", *addr, *authMode, *baoAddr, *baoMount, *templates)
	var err error
	if *tlsCert != "" && *tlsKey != "" {
		err = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil {
		log.Fatalf("ces-server: %v", err)
	}
}

// limitBody wraps a handler to cap request body size (hostile input hardening — go-ces parses SOAP/XML).
// logResp captures and logs the response body (TEMP DIAG: to inspect the CEP policy XML Windows rejects).
// logReq logs the request body (TEMP DIAG: to see the WSTEP RST + CSR Windows sends) and restores it.
func logReq(tag string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		log.Printf("DIAG %s req body=%s", tag, string(body))
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}

func logResp(tag string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &bodyRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		log.Printf("DIAG %s resp status=%d body=%s", tag, rec.status, rec.buf.String())
	})
}

type bodyRecorder struct {
	http.ResponseWriter
	buf    bytes.Buffer
	status int
}

func (b *bodyRecorder) WriteHeader(s int) { b.status = s; b.ResponseWriter.WriteHeader(s) }
func (b *bodyRecorder) Write(p []byte) (int, error) {
	b.buf.Write(p)
	return b.ResponseWriter.Write(p)
}

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
		next.ServeHTTP(w, r)
	})
}
