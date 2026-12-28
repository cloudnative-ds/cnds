package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cloudnative-ds/cnds/internal/agent/directoryctl"
	"github.com/cloudnative-ds/cnds/internal/directory"
	"github.com/cloudnative-ds/cnds/internal/pkinit"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

const (
	pkinitDir    = samba.StateDir + "/private/pkinit"
	krb5ConfPath = samba.StateDir + "/private/krb5.conf"
	samLDBPath   = samba.StateDir + "/private/sam.ldb"
	pkinitBegin  = "# cnds pkinit begin"
	pkinitEnd    = "# cnds pkinit end"
	// PKINITCertDir is the handoff mount where the enroller init container drops a CA-signed KDC cert
	// (kdc.crt chain + kdc.key); the agent copies it into pkinitDir. Empty/absent = the agent self-signs.
	PKINITCertDir = "/op/pkinit"
)

// configurePKINIT enables certificate logon (PKINIT) on the DC when the domain asks for it. samba's KDC is
// HEIMDAL, which reads its PKINIT configuration from a [kdc] section in krb5.conf — NOT the MIT-style
// kdc.conf (writing that configures nothing: Heimdal ignores it, the KDC reports "PKINIT not enabled"). So
// this writes a [kdc] block into private/krb5.conf (enable-pkinit, pkinit_identity, pkinit_anchors,
// pkinit_principal_in_certificate=yes) before the KDC starts. The KDC certificate is taken from
// private/pkinit/kdc.{crt,key} when present — a CA-signed cert enrolled by the pkinit init container, which
// real clients require because they validate the KDC against the NTAuth CA; otherwise the agent self-signs
// one (development only: a self-signed KDC cert does not chain to NTAuth, so a client must anchor it
// directly). Client trust = the CAs published in NTAuth (SambaTrustedCA, read offline from sam.ldb). EKU is
// enforced by the client cert itself plus pkinit_win2k_require_binding, not an MIT pkinit_eku_checking knob.
// Idempotent, re-applied at every boot, so a change to the published CAs or the cert is picked up on the next
// DC restart.
func (a *Agent) configurePKINIT(ctx context.Context, b Bootstrap) error {
	if !b.PKINIT {
		return nil
	}
	if err := a.FS.MkdirAll(pkinitDir); err != nil {
		return err
	}
	kdcCrt, kdcKey := pkinitDir+"/kdc.crt", pkinitDir+"/kdc.key"
	switch {
	case a.FS.Exists(PKINITCertDir+"/kdc.crt") && a.FS.Exists(PKINITCertDir+"/kdc.key"):
		// A CA-signed KDC cert enrolled by the init container: copy it in fresh each boot. Real
		// clients require it — a self-signed KDC cert does not chain to the NTAuth CA, so they reject the KDC.
		crt, rerr := a.FS.ReadFile(PKINITCertDir + "/kdc.crt")
		if rerr != nil {
			return fmt.Errorf("read enrolled KDC certificate: %w", rerr)
		}
		key, rerr := a.FS.ReadFile(PKINITCertDir + "/kdc.key")
		if rerr != nil {
			return fmt.Errorf("read enrolled KDC key: %w", rerr)
		}
		if err := a.FS.WriteFile(kdcKey, key, 0o600); err != nil {
			return err
		}
		if err := a.FS.WriteFile(kdcCrt, crt, 0o644); err != nil {
			return err
		}
	case !a.FS.Exists(kdcCrt) || !a.FS.Exists(kdcKey):
		// Development fallback: no enroller, so self-sign. A client must then anchor this cert directly.
		zone := directoryctl.ZoneOf(b.Realm)
		dns := strings.ToLower(b.HostName)
		if !strings.Contains(dns, ".") {
			dns += "." + zone
		}
		certPEM, keyPEM, err := pkinit.KDCCert(strings.ToUpper(b.Realm), dns, 10*365*24*time.Hour)
		if err != nil {
			return fmt.Errorf("forge KDC certificate: %w", err)
		}
		if err := a.FS.WriteFile(kdcKey, keyPEM, 0o600); err != nil {
			return err
		}
		if err := a.FS.WriteFile(kdcCrt, certPEM, 0o644); err != nil {
			return err
		}
	}
	// pkinit_anchors is Heimdal's trust for CLIENT certificates: the CAs published in NTAuth. Heimdal loads the
	// KDC's own certificate from pkinit_identity independently, so — unlike the MIT quirk this feature first
	// (wrongly) targeted — the KDC cert does NOT belong in the anchors.
	var anchors []string
	cas, err := a.ntAuthCAs(ctx, b.Realm)
	if err != nil {
		return err
	}
	// Drop stale anchor files before writing the current set.
	if names, err := a.FS.ReadDir(pkinitDir); err == nil {
		for _, n := range names {
			if strings.HasPrefix(n, "anchor-") {
				_ = a.FS.RemoveAll(pkinitDir + "/" + n)
			}
		}
	}
	for i, der := range cas {
		f := fmt.Sprintf("%s/anchor-%d.crt", pkinitDir, i)
		p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(der)})
		if err := a.FS.WriteFile(f, p, 0o644); err != nil {
			return err
		}
		anchors = append(anchors, f)
	}
	// Fetch the client-cert (logon) issuer CRL(s) to local PEM files so the KDC refuses a REVOKED logon cert at
	// PKINIT. The Heimdal KDC loads these via `pkinit_revoke = FILE:<crl>` in krb5.conf (it reads each file at
	// startup — hx509 load_crl accepts PEM or DER — and re-reads when the file's mtime changes). Fetched
	// synchronously here so the files exist before the KDC starts; refreshPKINITCRL keeps them fresh.
	crlPaths := a.fetchPKINITCRLs(ctx, b)
	return a.writeHeimdalPKINIT(anchors, crlPaths)
}

// ntAuthCAs reads the CA certificates published in the NTAuth store, offline from sam.ldb (the KDC is not
// running yet). It returns raw DER bytes.
func (a *Agent) ntAuthCAs(ctx context.Context, realm string) ([]string, error) {
	zone := directoryctl.ZoneOf(realm)
	base := "DC=" + strings.ReplaceAll(zone, ".", ",DC=")
	dn := "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration," + base
	out, _, err := a.Runner.Run(ctx, "", "ldbsearch", "-H", samLDBPath, "-b", dn, "-s", "base", "cACertificate")
	if err != nil {
		// No NTAuth object yet (no CA published): not an error, PKINIT simply trusts no client CA yet.
		if strings.Contains(out, "No such") {
			return nil, nil
		}
	}
	entries, perr := directory.ParseLDIF(out)
	if perr != nil {
		return nil, perr
	}
	for _, e := range entries {
		return e.Attrs["cacertificate"], nil
	}
	return nil, nil
}

// fetchPKINITCRLs downloads each client-cert (logon) issuer CRL (b.PKINITCRLURLs) to its OWN file
// (pkinit/crl-<i>.pem) and returns the files currently present, for one pkinit_revoke directive each.
//
// Heimdal reads only ONE CRL per `pkinit_revoke = FILE:` directive — a single bundled file leaves every CRL
// but the first unread, so a revoked logon cert whose CRL is not first would still authenticate. Hence one
// file + one directive per issuer. On a per-URL fetch failure (or a non-CRL / non-200 response) the existing
// file is KEPT and still used: a CRL-distribution outage must not drop revocation checking nor lock out logons.
// The KDC caches a CRL until its nextUpdate, so the mount's CRL expiry must be short for new revocations to be
// re-read in time (see EnsureCRLConfig / docs); refreshing the file keeps it current for that re-read.
func (a *Agent) fetchPKINITCRLs(ctx context.Context, b Bootstrap) []string {
	var paths []string
	hc := &http.Client{Timeout: 20 * time.Second}
	for i, u := range b.PKINITCRLURLs {
		p := fmt.Sprintf("%s/crl-%d.pem", pkinitDir, i) // PEM: samba's `tls crlfile` base64-decodes it (needs PEM)
		keep := func() {
			if a.FS.Exists(p) {
				paths = append(paths, p)
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			keep()
			continue
		}
		resp, err := hc.Do(req)
		if err != nil {
			log.Printf("cnds-agent: CRL fetch %s: %v (keeping current)", u, err)
			keep()
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		// Validate it is a PEM CRL, then store the PEM as-is (OpenBao serves PEM; samba `tls crlfile` wants PEM
		// — a DER file fails with "Base64 decoding error" and crashes the LDAP/TLS task at startup).
		if block, _ := pem.Decode(raw); resp.StatusCode != http.StatusOK || block == nil || block.Type != "X509 CRL" {
			log.Printf("cnds-agent: CRL fetch %s: HTTP %d / not a PEM CRL (keeping current)", u, resp.StatusCode)
			keep()
			continue
		}
		if cur, rerr := a.FS.ReadFile(p); rerr == nil && bytes.Equal(cur, raw) {
			paths = append(paths, p)
			continue
		}
		if werr := a.FS.WriteFile(p, raw, 0o644); werr != nil {
			log.Printf("cnds-agent: CRL write %s: %v", p, werr)
			keep()
			continue
		}
		log.Printf("cnds-agent: refreshed KDC CRL %s (%d bytes) — PKINIT revocation CRL updated", p, len(raw))
		paths = append(paths, p)
	}
	return paths
}

// refreshPKINITCRL re-fetches the issuer CRL files periodically so the KDC's pkinit_revoke sees new revocations
// (it re-reads each CRL file when its cached copy reaches nextUpdate — hence a short CRL expiry). The initial
// fetch happens synchronously in configurePKINIT; this only keeps the files fresh. Interval:
// CNDS_PKINIT_CRL_REFRESH (default 5m); keep it well under the CRL expiry.
func (a *Agent) refreshPKINITCRL(ctx context.Context, b Bootstrap) {
	if !b.PKINIT || len(b.PKINITCRLURLs) == 0 {
		return
	}
	interval := 5 * time.Minute
	if v := os.Getenv("CNDS_PKINIT_CRL_REFRESH"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			interval = d
		}
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.fetchPKINITCRLs(ctx, b)
		}
	}
}

// writeHeimdalPKINIT appends (or replaces) the cnds [kdc] PKINIT block in krb5.conf — the file Heimdal
// actually reads. pkinit_principal_in_certificate=yes is required: with "no" the KDC rejects the logon
// ("certificate not allowed to impersonate principal") despite a valid cert. pkinit_win2k settings give the
// strict binding Windows/KB5014754 clients expect. The block is appended (a second [kdc] section merges in
// Heimdal) and marker-guarded so it is rebuilt cleanly each boot.
func (a *Agent) writeHeimdalPKINIT(anchors []string, crlPaths []string) error {
	kdcCrt, kdcKey := pkinitDir+"/kdc.crt", pkinitDir+"/kdc.key"
	raw, err := a.FS.ReadFile(krb5ConfPath)
	if err != nil {
		return fmt.Errorf("read krb5.conf: %w", err)
	}
	conf := stripPKINITBlock(string(raw))
	if conf != "" && !strings.HasSuffix(conf, "\n") {
		conf += "\n"
	}

	var blk strings.Builder
	blk.WriteString(pkinitBegin + "\n")
	blk.WriteString("[kdc]\n")
	blk.WriteString("\tenable-pkinit = yes\n")
	fmt.Fprintf(&blk, "\tpkinit_identity = FILE:%s,%s\n", kdcCrt, kdcKey)
	for _, an := range anchors {
		fmt.Fprintf(&blk, "\tpkinit_anchors = FILE:%s\n", an)
	}
	blk.WriteString("\tpkinit_principal_in_certificate = yes\n")
	blk.WriteString("\tpkinit_win2k = no\n")
	blk.WriteString("\tpkinit_win2k_require_binding = yes\n")
	// Revocation: one pkinit_revoke directive per client-cert (logon) issuer CRL file. The Heimdal KDC loads
	// each (hx509 load_crl, PEM or DER) into its revoke context and attaches it to the PKINIT verify, so a
	// revoked logon cert is refused. The "FILE:" prefix is required by hx509_revoke_add_crl. One file per
	// directive (hx509 reads a single CRL per file). A missing file only disables PKINIT for that CRL (logged
	// warning) — it does not crash the KDC (unlike `tls crlfile`, which is for LDAPS, not the KDC).
	for _, p := range crlPaths {
		fmt.Fprintf(&blk, "\tpkinit_revoke = FILE:%s\n", p)
	}
	blk.WriteString(pkinitEnd + "\n")

	conf += blk.String()
	if err := a.FS.WriteFile(krb5ConfPath+".new", []byte(conf), 0o644); err != nil {
		return err
	}
	return a.FS.Rename(krb5ConfPath+".new", krb5ConfPath)
}

// stripPKINITBlock removes a previously written cnds PKINIT block, so the configuration is rebuilt
// cleanly at every boot.
func stripPKINITBlock(conf string) string {
	start := strings.Index(conf, pkinitBegin)
	if start < 0 {
		return conf
	}
	end := strings.Index(conf, pkinitEnd)
	if end < 0 || end < start {
		return conf
	}
	end += len(pkinitEnd)
	if end < len(conf) && conf[end] == '\n' {
		end++
	}
	return conf[:start] + conf[end:]
}

// bootstrap reads the provisioning parameters written by the operator.
func (a *Agent) bootstrap() (Bootstrap, error) {
	var b Bootstrap
	raw, err := a.FS.ReadFile(BootstrapFile)
	if err != nil {
		return b, err
	}
	return b, jsonUnmarshal(raw, &b)
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
