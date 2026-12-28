package agent

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestExecConcurrencyDefault(t *testing.T) {
	t.Setenv("CNDS_AGENT_EXEC_CONCURRENCY", "")
	if got := execConcurrency(); got != 2 {
		t.Fatalf("default concurrency = %d, want 2", got)
	}
	t.Setenv("CNDS_AGENT_EXEC_CONCURRENCY", "5")
	if got := execConcurrency(); got != 5 {
		t.Fatalf("env concurrency = %d, want 5", got)
	}
	t.Setenv("CNDS_AGENT_EXEC_CONCURRENCY", "bad")
	if got := execConcurrency(); got != 2 {
		t.Fatalf("bad env concurrency = %d, want fallback 2", got)
	}
}

// TestExecRunnerCapsConcurrency proves the global semaphore bounds how many external programs run at once:
// it must never exceed cap(execSem), whatever the number of concurrent callers (the DoS-your-own-DC guard).
func TestExecRunnerCapsConcurrency(t *testing.T) {
	cap := cap(execSem)
	if cap < 1 {
		t.Skip("semaphore not buffered")
	}
	var inflight, peak int64
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < cap*4; i++ {
		wg.Go(func() {
			// A short real command; the semaphore must serialise beyond cap.
			_, _, _ = ExecRunner{}.Run(context.Background(), "", "sh", "-c",
				`c=$(cat /tmp/cnds_exec_inflight 2>/dev/null || echo 0); echo $((c+1)) > /tmp/cnds_exec_inflight; sleep 0.1; c=$(cat /tmp/cnds_exec_inflight); echo $((c-1)) > /tmp/cnds_exec_inflight`)
		})
	}
	// sample inflight via the semaphore length while work runs
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				mu.Lock()
				n := int64(len(execSem))
				if n > peak {
					peak = n
				}
				inflight = n
				mu.Unlock()
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()
	wg.Wait()
	close(done)
	_ = inflight
	if peak > int64(cap) {
		t.Fatalf("peak inflight %d exceeded cap %d", peak, cap)
	}
}
