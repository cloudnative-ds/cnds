package agent

import (
	"fmt"
	"io"
	"slices"
	"time"
)

// writeAgentMetrics renders pod-local metrics in Prometheus text format from the agent status. Hand-written so
// the agent carries no client_golang dependency. A Prometheus PodMonitor scrapes this DIRECTLY from each pod
// (port StatusPort, path /metrics), complementing — not duplicating — the operator's aggregate
// cnds_domain_*/cnds_dc_* metrics. The scrape adds pod/namespace/node labels.
//
// The metric set is role-aware: a file-server member pod exposes cnds_fileserver_* (DC-only signals like DNS,
// replication or FSMO would be meaningless there), while a DC (or RODC) pod exposes cnds_dc_*.
func writeAgentMetrics(w io.Writer, st Status, fileServer bool, certExpiry map[string]time.Time) {
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	gauge := func(name, help, val string) {
		_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %s\n", name, help, name, name, val)
	}

	if fileServer {
		gauge("cnds_fileserver_up", "The file server's in-pod agent is serving (always 1 when scraped; absence = down).", "1")
		gauge("cnds_fileserver_joined", "The member is joined to the domain and serving SMB (1) or not yet (0).", b(st.SambaRunning))
		gauge("cnds_fileserver_shares", "Number of SMB shares this member currently serves.", fmt.Sprintf("%d", len(st.Shares)))
		_, _ = fmt.Fprintf(w, "# HELP cnds_fileserver_directory_syncs_total Reconcile passes the in-pod agent has run (config/shares convergence).\n")
		_, _ = fmt.Fprintf(w, "# TYPE cnds_fileserver_directory_syncs_total counter\n")
		_, _ = fmt.Fprintf(w, "cnds_fileserver_directory_syncs_total %d\n", st.DirectorySyncs)
		return
	}

	gauge("cnds_dc_up", "The DC's in-pod agent is serving (always 1 when scraped; absence = down).", "1")
	gauge("cnds_dc_dns_healthy", "The DC's AD DNS answers correctly (1) or not (0).", b(st.DNSHealthy))
	gauge("cnds_dc_replication_healthy", "DRS replication has no failures (1) or has failures (0).", b(st.ReplicationHealthy))
	gauge("cnds_dc_join_infra_ready", "The join infrastructure is present on this PDC holder (1) or not (0).", b(st.JoinInfraReady))

	_, _ = fmt.Fprintf(w, "# HELP cnds_dc_directory_syncs_total Directory reconcile passes the in-pod agent has run.\n")
	_, _ = fmt.Fprintf(w, "# TYPE cnds_dc_directory_syncs_total counter\n")
	_, _ = fmt.Fprintf(w, "cnds_dc_directory_syncs_total %d\n", st.DirectorySyncs)

	_, _ = fmt.Fprintf(w, "# HELP cnds_dc_fsmo_role FSMO roles this DC currently holds (one series per role).\n")
	_, _ = fmt.Fprintf(w, "# TYPE cnds_dc_fsmo_role gauge\n")
	for _, r := range st.FSMORoles {
		_, _ = fmt.Fprintf(w, "cnds_dc_fsmo_role{role=%q} 1\n", r)
	}

	if len(certExpiry) > 0 {
		names := make([]string, 0, len(certExpiry))
		for n := range certExpiry {
			names = append(names, n)
		}
		slices.Sort(names)
		_, _ = fmt.Fprintf(w, "# HELP cnds_dc_cert_expiry_timestamp_seconds Unix time when a DC certificate expires (one series per cert).\n")
		_, _ = fmt.Fprintf(w, "# TYPE cnds_dc_cert_expiry_timestamp_seconds gauge\n")
		for _, n := range names {
			_, _ = fmt.Fprintf(w, "cnds_dc_cert_expiry_timestamp_seconds{cert=%q} %d\n", n, certExpiry[n].Unix())
		}
	}
}
