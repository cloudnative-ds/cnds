//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestMultiDC covers V6 multi-DC: a domain with replicas=2 brings up a second DC that JOINS the first (not a
// fresh provision), one at a time, with healthy two-way replication and no pod IP left in the AD zone
// (decisions 0009 and 0022). Entirely in-cluster, no Windows.
func TestMultiDC(t *testing.T) {
	s := NewSuite(t, "MultiDC")
	const realm = "MDC.CNDS.TEST"
	const zone = "mdc.cnds.test"
	const sam = "/var/lib/samba/private/sam.ldb"

	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, "MDC", func(d *sambav1.SambaDomain) {
		// One set of two DCs (pods corp-dc-0/1). With no roles pinned, the operator auto-distributes the seven
		// FSMO roles across the two DCs (dcplan.Assign).
		d.Spec.DCs = []sambav1.DCSet{{Name: "dc", Count: 2}}
		d.Spec.Management = sambav1.ManagementManaged // directoryctl (and the evict/fsmo reconcilers) run only on a Managed DC
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))
	// DC 0 provisions, then DC 1 joins once DC 0 is ready — sequential, so allow generously.
	s.WaitReady("corp", 12*time.Minute)

	d := &sambav1.SambaDomain{}
	s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp"}, d))

	userOn := func(pod, user string) error {
		out, err := s.DCExec(pod, nil, "ldbsearch", "-H", sam, "(sAMAccountName="+user+")", "dn")
		if err != nil {
			return err
		}
		if !strings.Contains(out, "dn: CN="+user) {
			return fmt.Errorf("%s not on %s yet", user, pod)
		}
		return nil
	}

	t.Run("two-dcs-ready", func(t *testing.T) {
		if len(d.Status.DomainControllers) != 2 {
			t.Fatalf("want 2 DCs, got %d: %+v", len(d.Status.DomainControllers), d.Status.DomainControllers)
		}
		for _, dc := range d.Status.DomainControllers {
			if !dc.Ready {
				t.Errorf("DC %s not ready", dc.Name)
			}
		}
		// In-cluster health: both DCs serving => OK, and each reported reachable (operator -> agent).
		s.Eventually("domain health is OK with both DCs reachable", 90*time.Second, func() error {
			cur := &sambav1.SambaDomain{}
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp"}, cur); err != nil {
				return err
			}
			if cur.Status.Health != sambav1.HealthOK {
				return fmt.Errorf("health=%q (%s), want OK", cur.Status.Health, cur.Status.HealthMessage)
			}
			for _, dc := range cur.Status.DomainControllers {
				if !dc.Reachable {
					return fmt.Errorf("DC %s not reported reachable", dc.Name)
				}
			}
			return nil
		})
	})

	t.Run("fsmo-auto-distributed", func(t *testing.T) {
		// With no roles pinned, the operator spreads the seven FSMO roles across the two DCs via graceful
		// transfers, and mirrors live ownership into the status and the pod labels. Poll until it converges.
		allRoles := []string{"schema", "naming", "pdc", "rid", "infrastructure", "domaindns", "forestdns"}
		s.Eventually("roles distributed across both DCs (disjoint, union of 7)", 3*time.Minute, func() error {
			cur := &sambav1.SambaDomain{}
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp"}, cur); err != nil {
				return err
			}
			if len(cur.Status.DomainControllers) != 2 {
				return fmt.Errorf("want 2 DCs, got %d", len(cur.Status.DomainControllers))
			}
			a, b := cur.Status.DomainControllers[0].FSMORoles, cur.Status.DomainControllers[1].FSMORoles
			if len(a) == 0 || len(b) == 0 {
				return fmt.Errorf("roles not spread yet: dc-0=%v dc-1=%v", a, b)
			}
			if len(a)+len(b) != len(allRoles) {
				return fmt.Errorf("roles not all placed exactly once: dc-0=%v dc-1=%v", a, b)
			}
			return nil
		})
		// The pod labels track the live ownership: every role maps to exactly one pod carrying its label.
		s.Eventually("each role labels exactly one pod", 2*time.Minute, func() error {
			for _, role := range allRoles {
				n0 := s.Pod("corp-dc-0").Labels["fsmo.cnds.dev/"+role]
				n1 := s.Pod("corp-dc-1").Labels["fsmo.cnds.dev/"+role]
				if (n0 == "true") == (n1 == "true") {
					return fmt.Errorf("role %s: dc-0=%q dc-1=%q (want exactly one)", role, n0, n1)
				}
			}
			return nil
		})
	})

	t.Run("replication-barrier-ready-implies-converged", func(t *testing.T) {
		// The operator gates Ready on DRS health, so by the time the domain is Ready the
		// replication is already healthy — this is an immediate check, not a wait.
		out, err := s.DCExec("corp-dc-1", nil, "samba-tool", "drs", "showrepl", "--summary")
		if err != nil {
			t.Fatalf("showrepl on dc-1: %v", err)
		}
		if strings.Contains(strings.ToUpper(out), "FAIL") || strings.Contains(out, "LOGON_FAILURE") {
			t.Fatalf("domain is Ready but dc-1 replication is not healthy — barrier not enforced:\n%s", out)
		}
	})

	t.Run("two-way-replication", func(t *testing.T) {
		if _, err := s.DCExec("corp-dc-0", nil, "samba-tool", "user", "create", "alice", "--random-password", "-H", sam); err != nil {
			t.Fatalf("create alice on dc-0: %v", err)
		}
		if _, err := s.DCExec("corp-dc-1", nil, "samba-tool", "user", "create", "bob", "--random-password", "-H", sam); err != nil {
			t.Fatalf("create bob on dc-1: %v", err)
		}
		s.Eventually("alice (dc-0) replicates to dc-1", 3*time.Minute, func() error { return userOn("corp-dc-1", "alice") })
		s.Eventually("bob (dc-1) replicates to dc-0", 3*time.Minute, func() error { return userOn("corp-dc-0", "bob") })
	})

	t.Run("joined-dc-carries-replicated-gate", func(t *testing.T) {
		// The joined DC has the readiness gate, resolved True now that it is Ready (it was False while
		// converging, keeping it out of the round-robin domain Service). DC 0 carries no gate.
		found := false
		for _, c := range s.Pod("corp-dc-1").Status.Conditions {
			if string(c.Type) == "cnds.dev/replicated" {
				found = true
				if c.Status != corev1.ConditionTrue {
					t.Fatalf("dc-1 replicated gate = %s, want True once Ready", c.Status)
				}
			}
		}
		if !found {
			t.Fatal("dc-1 has no replicated readiness gate")
		}
		for _, c := range s.Pod("corp-dc-0").Status.Conditions {
			if string(c.Type) == "cnds.dev/replicated" {
				t.Error("dc-0 must not carry the replicated gate (provision root, never gated)")
			}
		}
	})

	t.Run("no-pod-ip-in-zone", func(t *testing.T) {
		// A join registers the pod IP; the agent replaces it with the Service address post-start (async), so
		// the stale pod-IP A clears shortly after readiness.
		podIPs := map[string]string{"dc-0": s.Pod("corp-dc-0").Status.PodIP, "dc-1": s.Pod("corp-dc-1").Status.PodIP}
		s.Eventually("no pod IP in the AD zone", 4*time.Minute, func() error {
			for name, podIP := range podIPs {
				out, err := s.DCExec("corp-dc-0", nil, "host", name+"."+zone, "127.0.0.1")
				if err != nil {
					return err
				}
				if strings.Contains(out, podIP) {
					return fmt.Errorf("%s.%s still resolves to pod IP %s:\n%s", name, zone, podIP, out)
				}
			}
			return nil
		})
	})

	t.Run("gpo-materialized-on-every-dc", func(t *testing.T) {
		// directoryctl runs on every Managed DC; each must materialize the GPT files in its own SYSVOL even
		// though the GPC/version steps are gated on the shared status. Without that, the DC
		// that did not win the create race would serve the GPC with no GPT files.
		s.must(env.Client.Create(s.ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "mdc-pol", Namespace: s.NS},
			Data:       map[string]string{"policy.json": `[{"keyname":"Software\\Policies\\Samba\\mdc","valuename":"Hi","class":"MACHINE","type":"REG_SZ","data":"there"}]`},
		}))
		gp := &sambav1.SambaGroupPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "mdcpol", Namespace: s.NS},
			Spec: sambav1.SambaGroupPolicySpec{
				DomainRef:   sambav1.LocalRef{Name: "corp"},
				DisplayName: "mdc multi-dc policy",
				Registry:    &sambav1.RegistrySource{ConfigMapRef: corev1.LocalObjectReference{Name: "mdc-pol"}},
			},
		}
		s.must(env.Client.Create(s.ctx, gp))
		var guid string
		s.Eventually("gpo has a GUID", 2*time.Minute, func() error {
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "mdcpol"}, gp); err != nil {
				return err
			}
			if gp.Status.GUID == "" {
				return fmt.Errorf("no GUID yet")
			}
			guid = gp.Status.GUID
			return nil
		})
		for _, dc := range []string{"corp-dc-0", "corp-dc-1"} {
			s.Eventually(dc+" has the GPT files", 2*time.Minute, func() error {
				base := "/var/lib/samba/sysvol/" + zone + "/Policies/" + guid
				if out, err := s.DCExec(dc, nil, "cat", base+"/GPT.INI"); err != nil || !strings.Contains(out, "Version=") {
					return fmt.Errorf("GPT.INI missing on %s: %v\n%s", dc, err, out)
				}
				if _, err := s.DCExec(dc, nil, "test", "-f", base+"/Machine/Registry.pol"); err != nil {
					return fmt.Errorf("Machine/Registry.pol missing on %s", dc)
				}
				return nil
			})
		}
	})

	t.Run("sysvol-syncs-out-of-band-content", func(t *testing.T) {
		// Write a file straight into the PDC's SYSVOL (dc-0 holds every FSMO role by default), bypassing any
		// CRD. The mTLS SYSVOL sync must carry it to the replica — this is the out-of-band / Detached path
		// that per-DC GPO materialization does NOT cover.
		scripts := "/var/lib/samba/sysvol/" + zone + "/scripts"
		if _, err := s.DCExec("corp-dc-0", nil, "sh", "-c", "mkdir -p "+scripts+" && printf synced-ok > "+scripts+"/oob-sync.txt"); err != nil {
			t.Fatalf("write out-of-band file on dc-0: %v", err)
		}
		s.Eventually("out-of-band SYSVOL file reaches dc-1", 2*time.Minute, func() error {
			out, err := s.DCExec("corp-dc-1", nil, "cat", scripts+"/oob-sync.txt")
			if err != nil || !strings.Contains(out, "synced-ok") {
				return fmt.Errorf("not replicated to dc-1 yet: %v %q", err, out)
			}
			return nil
		})
	})

	// Destructive — must be last. Graceful scale-down: drop dc-1 from spec.dcs with NO eviction annotations.
	// dc-1's own agent demotes it (samba-tool domain demote), which transfers its auto-distributed roles to
	// dc-0 and replicates its removal out; the operator then removes dc-1's Kubernetes resources (V6).
	t.Run("graceful-demote-scale-down", func(t *testing.T) {
		const serversDN = "CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=mdc,DC=cnds,DC=test"
		d := &sambav1.SambaDomain{}
		s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp"}, d))
		d.Spec.DCs = []sambav1.DCSet{{Name: "dc", Count: 1}} // scale the set 2 -> 1, no evict annotations
		s.must(env.Client.Update(s.ctx, d))

		s.Eventually("dc-1 gracefully demoted and removed", 6*time.Minute, func() error {
			// AD metadata gone (dc-1 removed itself cleanly).
			out, err := s.DCExec("corp-dc-0", nil, "ldbsearch", "-H", sam, "-b", serversDN, "-s", "one", "cn")
			if err != nil {
				return err
			}
			if strings.Contains(strings.ToUpper(out), "DC-1") {
				return fmt.Errorf("DC-1 still in AD:\n%s", out)
			}
			// Operator dropped it from status; its pod is terminating or gone.
			cur := &sambav1.SambaDomain{}
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp"}, cur); err != nil {
				return err
			}
			if len(cur.Status.DomainControllers) != 1 {
				return fmt.Errorf("status still lists %d DCs", len(cur.Status.DomainControllers))
			}
			pod := &corev1.Pod{}
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp-dc-1"}, pod); err == nil && pod.DeletionTimestamp == nil {
				return fmt.Errorf("corp-dc-1 pod still running")
			}
			return nil
		})
		// After demotion the lone survivor holds all seven roles again (they stack on a single DC).
		s.Eventually("dc-0 holds all 7 roles after scale-down", 3*time.Minute, func() error {
			cur := &sambav1.SambaDomain{}
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp"}, cur); err != nil {
				return err
			}
			if n := len(cur.Status.DomainControllers); n != 1 {
				return fmt.Errorf("want 1 DC, got %d", n)
			}
			if r := len(cur.Status.DomainControllers[0].FSMORoles); r != 7 {
				return fmt.Errorf("dc-0 holds %d roles, want 7", r)
			}
			return nil
		})
	})
}
