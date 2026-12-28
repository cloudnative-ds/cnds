package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

// cesMetrics holds hand-written Prometheus counters for the enrollment service (no client_golang dependency,
// matching the in-pod agent). Counters are incremented AFTER authentication (the count middleware wraps the
// inner CEP/CES handler, inside protect), so cnds_ces_enroll_* reflect real post-auth enrollment outcomes,
// not the 401 legs of the SPNEGO/Negotiate handshake. Exposed on a dedicated plain-HTTP port so Prometheus
// scrapes it without Kerberos or the server's TLS client-cert requirement.
type cesMetrics struct {
	cepRequests atomic.Int64 // CEP (policy) requests served
	cesRequests atomic.Int64 // CES (enrollment) requests received, post-auth
	cesSuccess  atomic.Int64 // CES enrollments that returned a certificate (2xx)
	cesFailure  atomic.Int64 // CES enrollments that failed (non-2xx)
	tlsCertPath string       // path of the server TLS cert, for the expiry gauge ("" disables it)
}

// certFileNotAfter reads a PEM file and returns the NotAfter of its first certificate.
func certFileNotAfter(path string) (time.Time, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, false
	}
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return time.Time{}, false
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			return c.NotAfter, true
		}
	}
}

// statusRecorder captures the response status so the enrollment outcome can be classified. Default 200 covers
// handlers that write a body without an explicit WriteHeader.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(c int) {
	r.status = c
	r.ResponseWriter.WriteHeader(c)
}

// Flush/Hijack are not needed by the SOAP handlers; the embedded ResponseWriter is enough.

// count wraps an inner handler, recording the request and (for CES) its success/failure by HTTP status.
func (m *cesMetrics) count(kind string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		switch kind {
		case "CEP":
			m.cepRequests.Add(1)
		case "CES":
			m.cesRequests.Add(1)
			if rec.status >= 200 && rec.status < 300 {
				m.cesSuccess.Add(1)
			} else {
				m.cesFailure.Add(1)
			}
		}
	})
}

// writeMetrics renders the counters in Prometheus text format.
func (m *cesMetrics) writeMetrics(w io.Writer) {
	counter := func(name, help string, val int64) {
		_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, val)
	}
	_, _ = fmt.Fprintf(w, "# HELP cnds_ces_up The ces-server is serving (always 1 when scraped; absence = down).\n# TYPE cnds_ces_up gauge\ncnds_ces_up 1\n")
	counter("cnds_ces_cep_requests_total", "CEP policy requests served (post-auth).", m.cepRequests.Load())
	counter("cnds_ces_enroll_requests_total", "CES enrollment requests received (post-auth).", m.cesRequests.Load())
	counter("cnds_ces_enroll_success_total", "CES enrollments that returned a certificate (HTTP 2xx).", m.cesSuccess.Load())
	counter("cnds_ces_enroll_failure_total", "CES enrollments that failed (non-2xx).", m.cesFailure.Load())

	if m.tlsCertPath != "" {
		if t, ok := certFileNotAfter(m.tlsCertPath); ok {
			_, _ = fmt.Fprintf(w, "# HELP cnds_ces_cert_expiry_timestamp_seconds Unix time when the ces-server TLS certificate expires.\n")
			_, _ = fmt.Fprintf(w, "# TYPE cnds_ces_cert_expiry_timestamp_seconds gauge\n")
			_, _ = fmt.Fprintf(w, "cnds_ces_cert_expiry_timestamp_seconds{cert=%q} %d\n", "tls", t.Unix())
		}
	}
}

// handler serves /metrics.
func (m *cesMetrics) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		m.writeMetrics(w)
	})
}
