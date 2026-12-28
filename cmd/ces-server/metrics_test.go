package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// handlerWithStatus returns a handler that writes the given HTTP status.
func handlerWithStatus(code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if code != http.StatusOK {
			w.WriteHeader(code)
		}
		_, _ = w.Write([]byte("body"))
	})
}

func serve(h http.Handler) {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x"))
	h.ServeHTTP(rr, req)
}

func TestCESMetricsCount(t *testing.T) {
	m := &cesMetrics{}

	// Two CEP requests.
	serve(m.count("CEP", handlerWithStatus(200)))
	serve(m.count("CEP", handlerWithStatus(200)))

	// Three CES requests: two succeed (2xx), one fails (500).
	serve(m.count("CES", handlerWithStatus(200)))
	serve(m.count("CES", handlerWithStatus(200)))
	serve(m.count("CES", handlerWithStatus(500)))

	if got := m.cepRequests.Load(); got != 2 {
		t.Errorf("cepRequests = %d, want 2", got)
	}
	if got := m.cesRequests.Load(); got != 3 {
		t.Errorf("cesRequests = %d, want 3", got)
	}
	if got := m.cesSuccess.Load(); got != 2 {
		t.Errorf("cesSuccess = %d, want 2", got)
	}
	if got := m.cesFailure.Load(); got != 1 {
		t.Errorf("cesFailure = %d, want 1", got)
	}

	var b strings.Builder
	m.writeMetrics(&b)
	out := b.String()
	for _, want := range []string{
		"cnds_ces_up 1",
		"# TYPE cnds_ces_enroll_requests_total counter",
		"cnds_ces_enroll_requests_total 3",
		"cnds_ces_enroll_success_total 2",
		"cnds_ces_enroll_failure_total 1",
		"cnds_ces_cep_requests_total 2",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output missing %q\n---\n%s", want, out)
		}
	}
}
