package resources

import (
	"strings"
	"testing"
)

// The gateway liveness must be LOCAL to slapd (a rootDSE search), so a transient upstream DC outage (e.g. a
// DC restart) flips readiness but never restarts the pod; only readiness is end-to-end (proxies to the DC).
func TestGWHealthProbeBase(t *testing.T) {
	live := gwHealthProbe(`""`, 60, 20, 6)
	if live.Exec == nil || len(live.Exec.Command) != 3 {
		t.Fatalf("liveness probe must be an exec with sh -c; got %+v", live.ProbeHandler)
	}
	lcmd := live.Exec.Command[2]
	if !strings.Contains(lcmd, `-b "" -s base`) {
		t.Errorf("liveness must search the rootDSE (-b \"\", local to slapd); got %q", lcmd)
	}
	if strings.Contains(lcmd, "GW_USER_BASE_DN") {
		t.Errorf("liveness must NOT touch the domain base (no dependency on the upstream DC); got %q", lcmd)
	}

	ready := gwHealthProbe(`"$GW_USER_BASE_DN"`, 10, 10, 3)
	rcmd := ready.Exec.Command[2]
	if !strings.Contains(rcmd, `-b "$GW_USER_BASE_DN" -s base`) {
		t.Errorf("readiness must search the domain base (end-to-end via the DC); got %q", rcmd)
	}
}
