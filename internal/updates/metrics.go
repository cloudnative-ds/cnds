package updates

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// updateMetrics holds hand-written Prometheus counters for the update server (no client_golang dependency,
// matching the in-pod agent and ces-server). Exposed on a dedicated plain-HTTP metrics port so Prometheus
// scrapes it without touching the client-facing update port.
type updateMetrics struct {
	syncRequests    atomic.Int64 // SyncUpdates requests served
	extRequests     atomic.Int64 // GetExtendedUpdateInfo requests served
	contentRequests atomic.Int64 // /content/ requests served
	contentBytes    atomic.Int64 // bytes of payload served

	mu      sync.Mutex
	clients map[string]time.Time // client id (remote host) -> last contact
}

func newUpdateMetrics() *updateMetrics { return &updateMetrics{clients: map[string]time.Time{}} }

// recordClient notes a client contact (a client that reached SyncUpdates), for the clients gauge + status.
func (m *updateMetrics) recordClient(id string) {
	if id == "" {
		return
	}
	m.mu.Lock()
	m.clients[id] = time.Now()
	m.mu.Unlock()
}

// clientStats returns the number of distinct clients seen and the most recent contact time.
func (m *updateMetrics) clientStats() (count int, last time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.clients {
		count++
		if t.After(last) {
			last = t
		}
	}
	return
}

// StatusReport is the JSON the operator scrapes from /_status to fill the CRD status (offered updates, the
// KBs it could not resolve, the client counter, and the catalog signature verification result).
type StatusReport struct {
	Offered          []OfferedUpdate  `json:"offered"`
	UnresolvedKBs    []string         `json:"unresolvedKBs,omitempty"`
	ClientsContacted int              `json:"clientsContacted"`
	LastContact      string           `json:"lastContact,omitempty"`   // RFC3339, empty if no client yet
	Signature        *SignatureStatus `json:"signature,omitempty"`     // catalog signature verification (OCI mode)
	CatalogEntries   int              `json:"catalogEntries"`          // total entries loaded from the destination catalog (freshness signal)
	Channel          string           `json:"channel,omitempty"`       // lineage channel stamped in the loaded catalog (provenance)
	CatalogDigest    string           `json:"catalogDigest,omitempty"` // _catalog manifest digest being served (OCI), for freshness vs the mirror
	CatalogError     string           `json:"catalogError,omitempty"`  // non-empty = _catalog present but unreadable/unsupported (version drift) — server is Degraded, serving 0 rather than a misleading partial offer
}

// SignatureStatus is the result of verifying the catalog's cosign signature at startup (OCI mode). It lets the
// operator surface, in UpdateServer.status, whether a server set to verify is actually serving a signed catalog.
type SignatureStatus struct {
	Mode      string `json:"mode"`                // "none" | "verify" | "require"
	Verified  bool   `json:"verified"`            // the catalog's signature validated against the configured key
	Digest    string `json:"digest,omitempty"`    // the catalog digest that was verified (ref:_catalog)
	CheckedAt string `json:"checkedAt,omitempty"` // RFC3339 time of the check
	Error     string `json:"error,omitempty"`     // verification error, if any (empty when verified)
}

// statusReport builds the current status snapshot.
func (s *Server) statusReport() StatusReport {
	count, last := s.metrics.clientStats()
	r := StatusReport{
		Offered:          s.offer.offeredUpdates(),
		UnresolvedKBs:    s.offer.unresolvedKBs,
		ClientsContacted: count,
	}
	if !last.IsZero() {
		r.LastContact = last.UTC().Format(time.RFC3339)
	}
	r.Signature = s.cfg.Signature
	r.CatalogEntries = s.offer.store.entryCount()
	r.Channel = s.offer.store.Channel()
	r.CatalogDigest = s.cfg.CatalogDigest
	r.CatalogError = s.catalogErr
	return r
}

// writeMetrics renders the counters in Prometheus text format.
func (s *Server) writeMetrics(w io.Writer) {
	m := s.metrics
	gauge := func(name, help string, val int64) {
		_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, val)
	}
	counter := func(name, help string, val int64) {
		_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, val)
	}
	_, _ = fmt.Fprintf(w, "# HELP cnds_update_up The update server is serving (always 1 when scraped; absence = down).\n# TYPE cnds_update_up gauge\ncnds_update_up 1\n")
	gauge("cnds_update_offered_updates", "Number of software-leaf updates currently offered to clients.", int64(len(s.offer.offeredUpdates())))
	gauge("cnds_update_unresolved_kbs", "Number of requested KBs absent from the mirrored store.", int64(len(s.offer.unresolvedKBs)))
	count, last := m.clientStats()
	gauge("cnds_update_clients_total", "Distinct clients that have contacted the server since start.", int64(count))
	if !last.IsZero() {
		_, _ = fmt.Fprintf(w, "# HELP cnds_update_last_contact_timestamp_seconds Unix time of the most recent client contact.\n# TYPE cnds_update_last_contact_timestamp_seconds gauge\ncnds_update_last_contact_timestamp_seconds %d\n", last.Unix())
	}
	counter("cnds_update_syncupdates_requests_total", "SyncUpdates requests served.", m.syncRequests.Load())
	counter("cnds_update_extendedinfo_requests_total", "GetExtendedUpdateInfo requests served.", m.extRequests.Load())
	counter("cnds_update_content_requests_total", "Content (/content/) requests served.", m.contentRequests.Load())
	counter("cnds_update_content_bytes_total", "Bytes of update payload served.", m.contentBytes.Load())
}

// MetricsHandler serves /metrics (Prometheus) and /_status (JSON for the operator) on the metrics port.
func (s *Server) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.writeMetrics(w)
	})
	mux.HandleFunc("/_status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.statusReport())
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}
