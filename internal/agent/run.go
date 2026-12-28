package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cloudnative-ds/cnds/internal/agent/directoryctl"
	"github.com/cloudnative-ds/cnds/internal/directory"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

// ExecRunner runs programs with os/exec.
type ExecRunner struct{}

// execSem bounds how many external programs the agent runs at once. The agent is a controller-runtime manager
// with ~a dozen directory controllers (fsmo, pso, gmsa, laps, group, site…), each with its own worker. When
// the operator churns the SambaDomain and its CRs — most sharply while a DC is joining, where everything
// requeues — those workers reconcile together and each shells out to `samba-tool`, which queries the local
// samba daemon's LDAP. A burst of 5–10 concurrent `samba-tool` saturates the daemon's handful of LDAP workers,
// starving the two things a join depends on: the KDC (so `kinit` times out) and DRS replication (so the
// joiner's DsGetNCChanges stalls). An agent must never DoS its own DC. The semaphore caps concurrency low
// enough to always leave daemon workers for DRS/KDC; it is NOT a correctness lock (commands are independent),
// only a load bound. Default 2, overridable with CNDS_AGENT_EXEC_CONCURRENCY.
var execSem = make(chan struct{}, execConcurrency())

func execConcurrency() int {
	if v := os.Getenv("CNDS_AGENT_EXEC_CONCURRENCY"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 2
}

func (ExecRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, string, error) {
	// Acquire a concurrency slot, but honour cancellation so a caller with a deadline is never wedged behind a
	// slow command holding the semaphore.
	select {
	case execSem <- struct{}{}:
		defer func() { <-execSem }()
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G702 -- exec without a shell; binary+args are operator-derived (CRD/agent), never shell-interpreted
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	return out.String(), errb.String(), err
}

// Handler serves the read-only status API.
func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+StatusPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a.Status())
	})
	// Per-DC Prometheus metrics, scraped DIRECTLY from each DC (complement the operator's aggregate metrics).
	mux.HandleFunc("GET "+MetricsPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		var certExpiry map[string]time.Time
		if !IsFileServer() {
			certExpiry = a.dcCertExpiries()
		}
		writeAgentMetrics(w, a.Status(), IsFileServer(), certExpiry)
	})
	return mux
}

// Serve runs the run loop of the supervised agent: status server, volume preparation, samba.
// It returns when samba exits or ctx is cancelled.
func (a *Agent) Serve(ctx context.Context) error {
	srv := &http.Server{Addr: fmt.Sprintf(":%d", StatusPort), Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	if out, _, err := a.Runner.Run(ctx, "", "samba", "--version"); err == nil {
		v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "Version "))
		a.update(func(s *Status) { s.SambaVersion = v })
	}
	if err := linkSystemConfig(); err != nil {
		return a.fail("system configuration links", err)
	}
	bootOrder := os.Getenv(BootstrapEnv)
	order := bootOrder == "provision" || bootOrder == "restore" || bootOrder == "join"
	for {
		ok, err := a.Prepare(ctx, order)
		if ok {
			break
		}
		if err != nil {
			log.Printf("cnds-agent: %v", err)
		}
		// Waiting for an order that only a new pod can carry, or for a human: keep serving status.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Second):
		}
	}
	if err := a.installConfig(ctx); err != nil {
		_ = a.fail("configuration", err)
		<-ctx.Done()
		return err
	}
	// A restored DC inherits the old DC's krb5.conf and a zone with no NS for itself, so it cannot find a KDC
	// nor let samba_dnsupdate register its DNS. Repair both locally before Samba starts.
	if a.Status().ProvisionedBy == "restored" {
		if b, err := a.bootstrap(); err == nil {
			a.fixupRestoredDNS(b)
		}
	}
	// Upgrade guard: before the daemon starts (and irreversibly migrates the database), refuse a Samba version
	// skip or downgrade unless the operator forced it. No-op on provision/join/restore and same-version
	// restarts; see versioncheck.go.
	if err := a.gateVersionUpgrade(order, a.Status().SambaVersion); err != nil {
		_ = a.fail("version upgrade", err)
		<-ctx.Done()
		return err
	}
	if b, err := a.bootstrap(); err == nil {
		// bind9 backend: convert to BIND9_DLZ and start named BEFORE Samba (Samba runs with `server services =
		// -dns`, so named owns port 53). named must be up before samba_dnsupdate (registerDCAddress) and before
		// any cross-realm kinit for a trust. A failure here is fatal — the DC would have no DNS at all.
		if b.usesBind9() {
			if err := a.setupBind9(ctx, b); err != nil {
				_ = a.fail("bind9 DNS backend", err)
				<-ctx.Done()
				return err
			}
			go a.runNamed(ctx)
		}
		if err := a.configurePKINIT(ctx, b); err != nil {
			log.Printf("cnds-agent: PKINIT not configured: %v", err)
		}
		// Keep the KDC's revocation CRL fresh so a revoked logon cert is refused at PKINIT without a DC restart
		// (Heimdal reloads the CRL on file change). No-op unless PKINIT + CRL issuers are configured.
		go a.refreshPKINITCRL(ctx, b)
		// Once Samba is up, pin this DC's A record to its Service address. `samba-tool domain join` registers
		// the pod IP and samba_dnsupdate only adds the Service IP alongside it, leaving a stale pod-IP A that
		// clients and inter-DC DRS could hit. `net ads dns register` replaces the record.
		go a.registerDCAddress(ctx, b)
		// SYSVOL replication runs on every DC (the PDC serves, the others pull), in Managed and Detached
		// alike — it does not depend on directoryctl.
		go a.runSysvolSync(ctx, b)
		// Report which FSMO roles this DC owns, read from the live directory (V6).
		go a.monitorFSMO(ctx, b)
		// Report the domain functional level and, on the schema master, raise it toward spec.functionalLevel
		// once every DC claims the target.
		go a.monitorFunctionalLevel(ctx, b)
		// Report whether this DC's own DNS records resolve the way clients need (A on the registered address,
		// _ldap._tcp SRV naming it), so a broken DNS registration is visible on the CR instead of only in logs.
		go a.monitorDNS(ctx, b)
		// Make sure this DC stays locatable in DNS. On a restored domain a DC cannot self-register over
		// GSS-TSIG, so write the locator records LIVE over ldapi when they are missing and this is the sole DC
		// (safe to rewrite the shared records). No-op for a healthy DC that already names itself.
		go a.ensureLocatorDNS(ctx, b)
	}
	go a.monitorReplication(ctx)
	return a.runSamba(ctx)
}

// monitorReplication reports DRS replication health in the agent status so the operator can gate a joined
// DC's readiness on convergence (V6). It runs on EVERY DC and PERMANENTLY:
//   - every DC, regardless of how its volume came to exist — provisioned or joined. ProvisionedBy is not
//     persisted across restarts, so a joined DC that merely restarts on its existing volume (StartExisting)
//     used to skip this monitor, leaving ReplicationHealthy stuck false and the operator gating it forever
//     (Q-01). The agent need not know whether it was joined: a single DC has no partners, so `drs showrepl`
//     prints "[ALL GOOD]" and reports healthy; only a DC with partners can report unhealthy.
//   - permanently (not "poll until first healthy, then stop"), so replication that breaks LATER is reported
//     too (Q-03). It polls every 15s until healthy, then backs off to a minute.
//
// `samba-tool drs showrepl --summary` is read-only — it does not bump the directory USN (verified against
// highestCommittedUSN) — so running it on single-DC domains does not break the "operator restart writes
// nothing" invariant (J1). A transient error (Samba not up yet) is not treated as unhealthy.
func (a *Agent) monitorReplication(ctx context.Context) {
	var period time.Duration
	for ctx.Err() == nil {
		out, serr, err := a.Runner.Run(ctx, "", "samba-tool", "drs", "showrepl", "--summary")
		if err == nil {
			up := strings.ToUpper(out)
			healthy := !strings.Contains(up, "FAIL") && !strings.Contains(up, "LOGON_FAILURE")
			a.update(func(s *Status) {
				s.ReplicationHealthy = healthy
				if healthy {
					s.ReplicationError = ""
				} else {
					s.ReplicationError = firstLine(out)
				}
			})
			if healthy {
				period = time.Minute // steady-state cadence once converged
			} else {
				period = 15 * time.Second
			}
		} else {
			// The command itself exited non-zero. A freshly-joined DC on a Hardened (NTLM-off) domain cannot
			// yet Kerberos-bind its OWN DRS endpoint, so `drs showrepl` returns LOGON_FAILURE until its Kerberos
			// state settles. Do NOT flip ReplicationHealthy (a start-up error must not read as "unhealthy" and
			// flap the gate), but DO surface the reason — otherwise ReplicationError stays empty and the CR
			// shows "replication converging ()" with no clue why. The operator also corroborates convergence
			// via the seed's view, so this no longer blocks readiness for minutes.
			if msg := firstLine(serr); msg != "" {
				a.update(func(s *Status) { s.ReplicationError = msg })
			} else if msg := firstLine(out); msg != "" {
				a.update(func(s *Status) { s.ReplicationError = msg })
			}
			period = 15 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(period):
		}
	}
}

// monitorFunctionalLevel reports the domain's functional level and, on the schema master, raises it toward
// the target (spec.functionalLevel) once it is safe. The barrier is read from the directory itself:
// `domain level show` reports the LOWEST DC functional level, so the raise waits until every DC has rolled to
// a config that claims at least the target — no cross-pod coordination needed. The three samba-tool steps are
// idempotent, and the raise is irreversible, so it runs only when the domain is genuinely below the target.
func (a *Agent) monitorFunctionalLevel(ctx context.Context, b Bootstrap) {
	for ctx.Err() == nil {
		if domainFL, lowestDC, ok := a.domainLevels(ctx); ok {
			a.update(func(s *Status) { s.DomainFunctionalLevel = domainFL })
			target := b.FunctionalLevel
			if target != "" && samba.FLRank(target) > samba.FLRank(domainFL) && samba.FLRank(lowestDC) >= samba.FLRank(target) {
				if roles, err := a.ownedFSMORoles(ctx, b.HostName); err == nil && slices.Contains(roles, "schema") {
					a.raiseFunctionalLevel(ctx, target)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// domainLevels returns the domain and lowest-DC functional-level labels, read in-process over the local
// ldapi socket (directory.LDAPI.DomainLevels), falling back to parsing `samba-tool domain level show` when
// the socket is not serving (e.g. during provisioning before the daemon is up). Same label format
// ("2016", "2008_R2") either way.
func (a *Agent) domainLevels(ctx context.Context) (domainFL, lowestDC string, ok bool) {
	if d, _, low, err := directory.SharedLDAPI(samLDBPath).DomainLevels(); err == nil && d != "" {
		return d, low, true
	}
	out, _, err := a.Runner.Run(ctx, "", "samba-tool", "domain", "level", "show")
	if err != nil {
		return "", "", false
	}
	d, low := samba.ParseDomainLevels(out)
	return d, low, true
}

// latestADSchema is the AD schema the schemaupgrade step targets. It is deliberately the newest schema the
// DC image's Samba supports (covers every functional level we provision) and NOT a SambaDomain field (Q-14):
// a newer schema always supports an older functional level and the step is a no-op when already current, so a
// user-chosen schema below the target FL would only ever break the raise. The user-facing knob is
// spec.functionalLevel; the schema tracks the image's Samba and moves with it.
const latestADSchema = "2019"

// raiseFunctionalLevel runs the irreversible raise on the schema master: schemaupgrade (a no-op when the
// schema is already current), functionalprep (idempotent), then level raise. Validated step-by-step and as a
// direct jump 2008_R2→2016.
func (a *Agent) raiseFunctionalLevel(ctx context.Context, target string) {
	log.Printf("cnds-agent: raising domain functional level to %s", target)
	for _, step := range [][]string{
		{"domain", "schemaupgrade", "--schema=" + latestADSchema},
		{"domain", "functionalprep", "--function-level=" + target},
		{"domain", "level", "raise", "--domain-level=" + target, "--forest-level=" + target},
	} {
		if _, stderr, err := a.Runner.Run(ctx, "", "samba-tool", step...); err != nil {
			log.Printf("cnds-agent: raise %v failed: %v: %s", step, err, lastLines(stderr, 2))
			return
		}
	}
	log.Printf("cnds-agent: domain functional level raised to %s", target)
	a.update(func(s *Status) { s.DomainFunctionalLevel = target })
}

// monitorDNS verifies, by querying the DC's own DNS (resolv.conf points at it first), that this DC's A
// record answers with its registered Service address and that the realm's _ldap._tcp SRV names it — i.e.
// clients can actually find it. Checking the result (not samba_dnsupdate's exit code) catches a write that
// succeeded with the wrong address too. A failure is reported only after a grace period, because
// samba_dnsupdate runs periodically and a just-started DC is legitimately not registered yet.
func (a *Agent) monitorDNS(ctx context.Context, b Bootstrap) {
	fqdn := strings.ToLower(b.HostName) + "." + strings.ToLower(b.Realm)
	zone := strings.ToLower(b.Realm)
	start := time.Now()
	const grace = 3 * time.Minute
	// Query the DC's own DNS directly (127.0.0.1) with `host`, NOT the system resolver: the pod's
	// HostAliases pin <name> -> Service IP in /etc/hosts, which the Go/libc resolver answers before ever
	// touching the zone — so a resolver lookup would report the A healthy even on an empty zone. `host`
	// talks straight to the server, so the check reflects what the zone actually holds.
	check := func() error {
		out, _, err := a.Runner.Run(ctx, "", "host", "-t", "A", fqdn, "127.0.0.1")
		if err != nil || (b.HostIP != "" && !strings.Contains(out, "has address "+b.HostIP)) {
			return fmt.Errorf("a record %s not %s in the zone: %s", fqdn, b.HostIP, firstLine(out))
		}
		out, _, err = a.Runner.Run(ctx, "", "host", "-t", "SRV", "_ldap._tcp."+zone, "127.0.0.1")
		if err != nil || !strings.Contains(out, fqdn) {
			return fmt.Errorf("SRV _ldap._tcp.%s does not name %s: %s", zone, fqdn, firstLine(out))
		}
		return nil
	}
	for ctx.Err() == nil {
		err := check()
		a.update(func(s *Status) {
			s.DNSHealthy = err == nil
			switch {
			case err == nil:
				s.DNSError = ""
			case time.Since(start) > grace:
				s.DNSError = err.Error()
			default:
				s.DNSError = "" // within grace: pending, not an error yet
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(60 * time.Second):
		}
	}
}

// fixupRestoredDNS pins a restored DC's krb5.conf at the local KDC before Samba starts. The backup "online"
// restore leaves the inherited krb5.conf pointing at the old DC via now-stale SRV, so without this the DC
// could not find a KDC at start-up. The DC-locator DNS records are NOT written here: they are registered
// LIVE post-start by registerRestoredDNS over ldapi, because a renamed restored DC cannot self-register over
// GSS-TSIG and the in-DB seed left them tombstoned. The machine identity is already coherent after restore,
// so no secret surgery is needed.
func (a *Agent) fixupRestoredDNS(b Bootstrap) {
	krb5 := fmt.Sprintf("[libdefaults]\n\tdefault_realm = %s\n\tdns_lookup_kdc = false\n\tdns_lookup_realm = false\n\trdns = false\n[realms]\n\t%s = {\n\t\tkdc = 127.0.0.1\n\t}\n", b.Realm, b.Realm)
	if err := a.FS.WriteFile(samba.StateDir+"/private/krb5.conf", []byte(krb5), 0o644); err != nil {
		log.Printf("cnds-agent: restore krb5 fixup: %v", err)
	}
}

// ensureLocatorDNS makes sure this DC is locatable in DNS, writing its DC-locator records (the realm and
// _msdcs SRV set, apex SOA/NS, its A, and its <dsa-guid>._msdcs CNAME) LIVE over the privileged ldapi socket
// when they are missing. It exists because a restored DC — the temporary one, or the final DC that reclaims
// the original name — cannot self-register over GSS-TSIG (the restored domain's acceptor rejects the TSIG),
// and the in-database seed left records tombstoned (served as NAME_DOES_NOT_EXIST).
//
// It only writes when (a) the realm's _ldap._tcp SRV does not already name this DC, AND (b) this is the SOLE
// DC. The sole-DC guard is what makes an authoritative rewrite safe: the locator SRV are shared nodes, so
// replacing them with just this DC is correct only when there is no other DC to clobber. A healthy DC already
// names itself (first check, no write); a DC joining a multi-DC domain is left to samba_dnsupdate. A restore
// always converges to a single DC (the reclaimed-name final DC, after the temporary one is evicted), so both
// the temp DC and the final DC are covered. Runs for every DC and is a no-op once the records are correct.
func (a *Agent) ensureLocatorDNS(ctx context.Context, b Bootstrap) {
	fqdn := strings.ToLower(b.HostName) + "." + strings.ToLower(b.Realm)
	zone := strings.ToLower(b.Realm)
	for ctx.Err() == nil {
		l := directory.SharedLDAPI(samLDBPath)
		// Always publish this DC's OWN records (A + GUID CNAME) — per-DC nodes, safe in any topology. This is
		// what lets a joined DC on a restored domain (where GSS-TSIG self-registration fails) be reached by DRS,
		// so inter-DC replication and scale-up stay healthy, not just the sole-DC case.
		ownErr := l.RegisterOwnRecords(b.Realm, fqdn, b.HostIP)
		// The shared locator SRV + apex may only be authoritatively (re)written by the SOLE DC. A restore
		// converges to one LIVE DC — but a fast restore (restoredDCName) leaves the backup's original DC as a
		// GHOST nTDSDSA, so DCCount reports 2 and the write would be skipped. The apex NS is then never written
		// and, on the bind9 backend, named rejects the zone ("has no NS records") and crash-loops. A restored
		// DC IS the authoritative DC (the ghost is dead), so treat ProvisionedBy=="restored" as sole here (what
		// samba-op's unconditional seed_apex did). The host-SRV check below still prevents redundant writes once
		// named serves; a multi-DC member (joined) leaves the shared SRV to dc-0 / samba_dnsupdate.
		if n, err := l.DCCount(); (err == nil && n == 1) || a.FS.Exists(RestoredMarkerFile) {
			if out, _, e := a.Runner.Run(ctx, "", "host", "-t", "SRV", "_ldap._tcp."+zone, "127.0.0.1"); e != nil || !strings.Contains(out, fqdn) {
				if err := l.RegisterDCLocator(b.Realm, fqdn, b.HostIP); err != nil {
					log.Printf("cnds-agent: locator DNS register (retrying): %v", err)
				} else {
					log.Printf("cnds-agent: locator DNS registered live for %s", fqdn)
				}
			}
		}
		if ownErr == nil {
			return // our own records are published (DRS can resolve us); done
		}
		log.Printf("cnds-agent: own DNS records register (retrying): %v", ownErr)
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
	}
}

// registerDCAddress replaces this DC's A record with its Service address (best-effort, retried until Samba
// and the machine credentials are ready), removing the stale pod IP left by a join.
func (a *Agent) registerDCAddress(ctx context.Context, b Bootstrap) {
	if b.HostIP == "" || b.HostName == "" {
		return
	}
	// Only a joined DC needs this: `samba-tool domain join` registered the pod IP. A provisioned DC (dc-0)
	// already has its A set to the Service address via --host-ip, so re-registering it is a needless
	// directory write (it would make the operator-restart-no-effect invariant churn).
	if a.Status().ProvisionedBy != "joined" {
		return
	}
	fqdn := strings.ToLower(b.HostName + "." + b.Realm)
	for ctx.Err() == nil {
		if _, _, err := a.Runner.Run(ctx, "", "net", "ads", "dns", "register", fqdn, b.HostIP, "-P"); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
	}
}

// runDirectory runs the directory reconcilers of a Managed domain until ctx is done, restarting them
// after an error (the API server or samba may not be reachable yet).
func (a *Agent) runDirectory(ctx context.Context) {
	raw, err := a.FS.ReadFile(BootstrapFile)
	var b Bootstrap
	if err == nil {
		err = json.Unmarshal(raw, &b)
	}
	if err != nil {
		a.update(func(s *Status) { s.DirectoryError = "bootstrap parameters: " + err.Error() })
		return
	}
	// bind9 backend only: let the trust reconciler wire a trusted forest's forward zone and SIGHUP named, so a
	// SambaTrust needs no hand-written conditionalForwarder and no DC restart (#2). Nil otherwise.
	var trustDNS directoryctl.TrustDNS
	if b.usesBind9() {
		trustDNS = newBindTrustDNS(a.FS, a.reloadNamed, b)
	}
	for ctx.Err() == nil {
		err := directoryctl.Run(ctx, directoryctl.Options{
			Runner: a.Runner, TrustDNS: trustDNS, Zone: directoryctl.ZoneOf(b.Realm), HostName: b.HostName, Syncs: &a.syncs, Join: &a.joinInfra, NTAuth: &a.ntAuthOrphans, GPOScan: &a.gpoOrphans, AdminExpiry: &a.adminExpiry,
		})
		if ctx.Err() != nil {
			return
		}
		log.Printf("cnds-agent: directory reconcilers stopped: %v", err)
		a.update(func(s *Status) { s.DirectoryError = fmt.Sprint(err) })
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
}

func (a *Agent) installConfig(ctx context.Context) error {
	conf, err := a.FS.ReadFile(samba.ConfigFile)
	if err != nil {
		return err
	}
	conf = a.pinFunctionalLevel(ctx, conf)
	dst := samba.StateDir + "/etc/smb.conf"
	if err := a.FS.WriteFile(dst+".new", conf, 0o644); err != nil {
		return err
	}
	// Validate the candidate BEFORE swapping it in (Q-02): testparm the .new file and rename only on success,
	// so a rejected configuration never becomes the live smb.conf. The previous order renamed first, leaving
	// an invalid config in place when testparm then failed.
	if _, stderr, err := a.Runner.Run(ctx, "", "testparm", "-s", dst+".new"); err != nil {
		_ = a.FS.RemoveAll(dst + ".new")
		return fmt.Errorf("config rejected by testparm (not installed): %w: %s", err, lastLines(stderr, 3))
	}
	return a.FS.Rename(dst+".new", dst)
}

// pinFunctionalLevel ensures the running smb.conf claims at least the domain's own functional level. The
// operator writes `ad dc functional level` only when spec.functionalLevel is set; a DC that JOINED an
// existing forest (joinExisting / a takeover) inherits the forest's level from spec.functionalLevel being
// unset, so the config omits the line and samba defaults to 2008_R2. When the joined forest is above that,
// samba refuses to prime its database ("'ad dc functional level' maps to 4, which is less than the domain
// functional level of 7") and the DC crash-loops. Read the real level offline from sam.ldb and pin it, so
// the adopted forest's authoritative level — not an unset spec default — decides. A no-op when the config
// already sets the line (spec.functionalLevel was given) or the level cannot be read (fresh/empty volume).
func (a *Agent) pinFunctionalLevel(ctx context.Context, conf []byte) []byte {
	if bytes.Contains(conf, []byte("ad dc functional level")) {
		return conf
	}
	fl := a.readDomainFL(ctx)
	if fl == "" {
		return conf
	}
	i := bytes.Index(conf, []byte("[global]"))
	if i < 0 {
		return conf
	}
	nl := bytes.IndexByte(conf[i:], '\n')
	if nl < 0 {
		return conf
	}
	at := i + nl + 1
	line := []byte("\tad dc functional level = " + fl + "\n")
	return append(append(append([]byte{}, conf[:at]...), line...), conf[at:]...)
}

func (a *Agent) runSamba(ctx context.Context) error {
	args := []string{"--foreground", "--no-process-group", "--debug-stdout"}
	if lvl := os.Getenv("SAMBA_DEBUG_LEVEL"); lvl != "" {
		args = append(args, "-d", lvl)
	}
	cmd := exec.Command("samba", args...) // #nosec G702 -- exec without a shell; fixed binary, operator-derived args
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return a.fail("start samba", err)
	}
	a.update(func(s *Status) { s.Phase, s.SambaRunning, s.Error = PhaseRunning, true, "" })
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if directoryctl.Enabled() {
		go a.runDirectory(ctx)
	}
	select {
	case err := <-done:
		a.update(func(s *Status) { s.SambaRunning = false })
		return fmt.Errorf("samba exited: %v", err)
	case <-ctx.Done():
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-done:
			if err != nil {
				log.Printf("samba exited after SIGTERM: %v", err)
			}
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			if err := <-done; err != nil {
				log.Printf("samba killed after shutdown timeout: %v", err)
			}
		}
		return nil
	}
}

// SupervisedFlag marks the child process started by Init.
const SupervisedFlag = "--supervised"

// Init is PID 1 of the DC container: it starts the agent as a child, forwards signals to it and reaps
// every orphan (samba forks many processes). It exits with the child's status.
func Init(self string, args []string) int {
	child := exec.Command(self, append(args, SupervisedFlag)...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGCHLD, syscall.SIGHUP)
	if err := child.Start(); err != nil {
		log.Printf("cnds-agent init: %v", err)
		return 1
	}
	pid := child.Process.Pid
	for sig := range sigs {
		if sig != syscall.SIGCHLD {
			_ = syscall.Kill(-pid, sig.(syscall.Signal)) // whole process group: agent and samba
			continue
		}
		for {
			var ws syscall.WaitStatus
			p, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if p <= 0 || err != nil {
				break
			}
			if p == pid {
				if ws.Exited() {
					return ws.ExitStatus()
				}
				return 128 + int(ws.Signal())
			}
		}
	}
	return 0
}

// Install copies the running binary to dst (init container: the DC image does not ship the agent).
func Install(dst string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	in, err := os.Open(self)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// linkSystemConfig points the default Samba and Kerberos paths at the volume, so that any Samba image
// works and samba-tool finds the generated configuration (the DC image only needs Samba packages).
func linkSystemConfig() error {
	for link, target := range map[string]string{
		"/etc/samba":     samba.StateDir + "/etc",
		"/etc/krb5.conf": samba.StateDir + "/private/krb5.conf",
	} {
		if cur, err := os.Readlink(link); err == nil && cur == target {
			continue
		}
		if err := os.RemoveAll(link); err != nil {
			return err
		}
		if err := os.Symlink(target, link); err != nil {
			return err
		}
	}
	return nil
}
