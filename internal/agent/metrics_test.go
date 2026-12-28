package agent

import (
	"strings"
	"testing"
	"time"
)

func TestWriteAgentMetricsDC(t *testing.T) {
	var b strings.Builder
	writeAgentMetrics(&b, Status{
		DNSHealthy:         true,
		ReplicationHealthy: false,
		JoinInfraReady:     true,
		DirectorySyncs:     7,
		FSMORoles:          []string{"pdc", "rid"},
	}, false, map[string]time.Time{"kdc": time.Unix(1893456000, 0)})
	out := b.String()
	for _, want := range []string{
		"cnds_dc_up 1",
		"cnds_dc_dns_healthy 1",
		"cnds_dc_replication_healthy 0",
		"cnds_dc_join_infra_ready 1",
		"# TYPE cnds_dc_directory_syncs_total counter",
		"cnds_dc_directory_syncs_total 7",
		`cnds_dc_fsmo_role{role="pdc"} 1`,
		`cnds_dc_fsmo_role{role="rid"} 1`,
		`cnds_dc_cert_expiry_timestamp_seconds{cert="kdc"} 1893456000`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("DC metrics output missing %q\n---\n%s", want, out)
		}
	}
	// A DC must not emit file-server series.
	if strings.Contains(out, "cnds_fileserver_") {
		t.Errorf("DC metrics leaked a fileserver series\n---\n%s", out)
	}
}

func TestWriteAgentMetricsFileServer(t *testing.T) {
	var b strings.Builder
	writeAgentMetrics(&b, Status{
		SambaRunning:   true,
		Shares:         []string{"data", "profiles", "home"},
		DirectorySyncs: 3,
		// DC-only fields set, to prove they are NOT emitted for a member.
		DNSHealthy: true,
		FSMORoles:  []string{"pdc"},
	}, true, nil)
	out := b.String()
	for _, want := range []string{
		"cnds_fileserver_up 1",
		"cnds_fileserver_joined 1",
		"cnds_fileserver_shares 3",
		"# TYPE cnds_fileserver_directory_syncs_total counter",
		"cnds_fileserver_directory_syncs_total 3",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("file-server metrics output missing %q\n---\n%s", want, out)
		}
	}
	// A member must not emit DC-only series (DNS / FSMO / replication).
	for _, unwanted := range []string{"cnds_dc_dns_healthy", "cnds_dc_fsmo_role", "cnds_dc_replication_healthy", "cnds_dc_up"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("file-server metrics leaked DC series %q\n---\n%s", unwanted, out)
		}
	}
}
