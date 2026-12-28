package agent

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cloudnative-ds/cnds/internal/samba"
	"github.com/cloudnative-ds/cnds/internal/sysvolsync"
)

// SyncPort serves this DC's SYSVOL to peer DCs over mutually authenticated TLS (the DC's cert-manager
// certificate, verified against the domain CA). The replicas pull from the PDC emulator (V6).
const SyncPort = 9101

// runSysvolSync replicates SYSVOL across DCs without DFS-R. Every DC serves its own SYSVOL on SyncPort; a DC
// that is not the PDC emulator pulls from the PDC on a loop. This works in Managed and Detached alike (it
// does not depend on directoryctl) and carries out-of-band content, unlike per-DC GPO materialization.
func (a *Agent) runSysvolSync(ctx context.Context, b Bootstrap) {
	zone := strings.ToLower(b.Realm)
	root := samba.StateDir + "/sysvol/" + zone
	self := strings.ToLower(b.HostName) + "." + zone

	go a.serveSysvol(ctx, root)

	// Pull-then-watch: pull the full tree (a manifest diff — transfers only what changed, and catches
	// anything the event stream missed, including writes during a restart), then long-poll the PDC's
	// /sysvol/watch until it signals a change or ~55s elapse, and loop. A change reacts at once; a quiet
	// period still runs a full pull about once a minute. lastGen carries the PDC's generation across ticks.
	var lastGen uint64
	backoff := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(15 * time.Second):
			return true
		}
	}
	for ctx.Err() == nil {
		pdc, err := a.pdcFQDN(ctx)
		if err != nil {
			log.Printf("cnds-agent: sysvol sync: resolve PDC: %v", err)
			if !backoff() {
				return
			}
			continue
		}
		if pdc == "" || strings.EqualFold(pdc, self) {
			// This DC is the PDC emulator (the authority) — it serves, it does not pull. Re-check later in
			// case the PDC role transfers to another DC.
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
			continue
		}
		base := "https://" + net.JoinHostPort(pdc, strconv.Itoa(SyncPort))
		c, err := sysvolsync.NewClient(base, samba.TLSCertFile, samba.TLSKeyFile, samba.TLSCAFile)
		if err != nil {
			log.Printf("cnds-agent: sysvol sync client: %v", err)
			if !backoff() {
				return
			}
			continue
		}
		if w, r, err := c.Pull(ctx, root); err != nil {
			log.Printf("cnds-agent: sysvol pull from %s: %v", pdc, err)
			if !backoff() {
				return
			}
			continue
		} else if w+r > 0 {
			log.Printf("cnds-agent: sysvol synced from %s (%d written, %d removed)", pdc, w, r)
		}
		if g, err := c.Watch(ctx, lastGen); err != nil {
			// PDC unreachable or the long-poll was cut: short backoff, keep lastGen so the next watch still
			// detects a change we might have missed.
			if ctx.Err() == nil {
				log.Printf("cnds-agent: sysvol watch %s: %v", pdc, err)
			}
			if !backoff() {
				return
			}
		} else {
			lastGen = g
		}
	}
}

func (a *Agent) serveSysvol(ctx context.Context, root string) {
	tlsCfg, err := sysvolsync.ServerTLSConfig(samba.TLSCertFile, samba.TLSKeyFile, samba.TLSCAFile)
	if err != nil {
		log.Printf("cnds-agent: sysvol sync server TLS: %v", err)
		return
	}
	// The authority watches its own SYSVOL so a replica's long-poll wakes the instant content changes
	// (out-of-band edits, GPO materialization). If inotify is unavailable the replicas still converge via
	// the periodic full pull, so a watcher failure is non-fatal.
	n := sysvolsync.NewNotifier()
	if wt, err := sysvolsync.NewWatcher(root, n); err != nil {
		log.Printf("cnds-agent: sysvol watch disabled (periodic pull only): %v", err)
	} else {
		go wt.Run(ctx)
	}
	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", SyncPort),
		Handler:           sysvolsync.Handler(root, n),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	if err := srv.ListenAndServeTLS("", ""); err != nil && ctx.Err() == nil {
		log.Printf("cnds-agent: sysvol sync server: %v", err)
	}
}

// pdcFQDN returns the AD FQDN of the PDC emulator (e.g. dc-0.realm) by reading the role owner from sam.ldb.
func (a *Agent) pdcFQDN(ctx context.Context) (string, error) {
	out, stderr, err := a.Runner.Run(ctx, "", "samba-tool", "fsmo", "show", "-H", samba.StateDir+"/private/sam.ldb")
	if err != nil {
		return "", fmt.Errorf("fsmo show: %w: %s", err, lastLines(stderr, 1))
	}
	for line := range strings.SplitSeq(out, "\n") {
		rest, ok := strings.CutPrefix(line, "PdcEmulationMasterRole owner:")
		if !ok {
			continue
		}
		// rest is a DN like " CN=NTDS Settings,CN=DC-0,CN=Servers,CN=...". The server is the CN after the
		// "NTDS Settings" component.
		parts := strings.Split(strings.TrimSpace(rest), ",")
		if len(parts) >= 2 {
			server := strings.TrimPrefix(parts[1], "CN=")
			if server != "" {
				return strings.ToLower(server) + "." + a.zoneHint(parts), nil
			}
		}
	}
	return "", nil
}

// zoneHint reconstructs the DNS zone (lower-case realm) from the DC=... components of the owner DN, so the
// PDC FQDN does not depend on a separately passed zone.
func (a *Agent) zoneHint(dnParts []string) string {
	var dcs []string
	for _, p := range dnParts {
		if v, ok := strings.CutPrefix(strings.TrimSpace(p), "DC="); ok {
			dcs = append(dcs, strings.ToLower(v))
		}
	}
	return strings.Join(dcs, ".")
}
