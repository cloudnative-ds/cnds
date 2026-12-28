package directoryctl

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/dcplan"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// FSMOReconciler converges FSMO role placement to the plan derived from spec.dcs (dcplan.Assign). It runs
// on every Managed DC; each agent computes the same plan and pulls only the roles planned for its own
// position, so with a role mapped to exactly one DC no two agents contend and no leader election is needed.
// The pull is a graceful `samba-tool fsmo transfer` (the current holder must be up); a dead holder is the
// eviction path, not placement.
type FSMOReconciler struct{ *Env }

func (r *FSMOReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	d := &sambav1.SambaDomain{}
	if err := r.Client.Get(ctx, req.NamespacedName, d); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if d.Name != r.Domain {
		return ctrl.Result{}, nil
	}
	member, local, ok := splitHost(r.HostName)
	if !ok {
		return ctrl.Result{}, nil
	}
	insts := dcplan.Expand(d.Spec.DCs, dcplan.DefaultName(d))
	myGlobal := -1
	for _, in := range insts {
		if in.Member == member && in.Local == local {
			myGlobal = in.Global
			break
		}
	}
	if myGlobal < 0 {
		return ctrl.Result{}, nil
	}
	assign := dcplan.Assign(d.Spec.DCs, dcplan.DefaultName(d))
	var want []string
	for role, g := range assign {
		if g == myGlobal {
			want = append(want, role)
		}
	}
	owned, err := r.ownedRoles(ctx)
	if err != nil {
		return ctrl.Result{}, err
	}
	for _, role := range want {
		if owned[role] {
			continue // already here (idempotent)
		}
		// Graceful transfer pulls the role to this DC from its current owner over DRS; if the owner is
		// unreachable it errors and controller-runtime retries with backoff.
		log.Printf("cnds-agent: fsmo transfer role=%s to %s", role, r.HostName)
		if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "fsmo", "transfer", "--role="+role); err != nil {
			// The two DNS FSMO roles cannot be *transferred* to a DC that joined a restored domain: samba-tool
			// fails with LDAP_INSUFFICIENT_ACCESS writing fSMORoleOwner on the DomainDnsZones/ForestDnsZones
			// infrastructure object, even though the partition is a writable replica here. A forced *seize* is
			// the accepted way to move DNS roles — but ONLY for THAT precise, deterministic refusal (Q-04).
			// A transfer that fails for any other reason (the owner unreachable: a transient network cut or a
			// partition) must NOT seize: the owner may be alive, and seizing a live owner's role is the
			// split-brain the whole no-auto-seize stance guards against. Those errors are returned
			// so controller-runtime retries with backoff; the role moves by transfer once the owner is back.
			if (role == "domaindns" || role == "forestdns") && isInsufficientAccess(stderr) {
				log.Printf("cnds-agent: fsmo seize --force role=%s to %s (DNS role, transfer refused with insufficient-access)", role, r.HostName)
				if _, sstderr, serr := r.LDB.Runner.Run(ctx, "", "samba-tool", "fsmo", "seize", "--role="+role, "--force"); serr != nil {
					return ctrl.Result{}, fmt.Errorf("fsmo seize %s to %s: %w: %s", role, r.HostName, serr, firstLine(sstderr))
				}
				continue
			}
			return ctrl.Result{}, fmt.Errorf("fsmo transfer %s to %s: %w: %s", role, r.HostName, err, firstLine(stderr))
		}
	}
	return ctrl.Result{RequeueAfter: time.Minute}, nil // periodic reconvergence net
}

// ownedRoles returns the roles whose owner server is this DC (CN = upper-case host name). It is an Env method
// so the directory-write gate (isDirectoryWriter, S-04) can reuse it as well as the FSMO reconciler.
func (e *Env) ownedRoles(ctx context.Context) (map[string]bool, error) {
	// Fast path: read fSMORoleOwner in-process over the local ldapi socket (directory.LDAPI.FSMOMap) — no
	// `samba-tool fsmo show` fork. This gate (isDirectoryWriter, S-04) and the FSMO reconciler both call it,
	// so avoiding the per-call Python fork removes a chunk of the reconcile-time load on the DC.
	if m, err := directory.SharedLDAPI(e.LDB.URL).FSMOMap(); err == nil && len(m) > 0 {
		owned := map[string]bool{}
		for role, server := range m {
			if strings.EqualFold(server, e.HostName) {
				owned[role] = true
			}
		}
		return owned, nil
	}
	// Fallback: parse `samba-tool fsmo show` (e.g. before the daemon serves ldapi during provisioning).
	out, stderr, err := e.LDB.Runner.Run(ctx, "", "samba-tool", "fsmo", "show", "-H", e.LDB.URL)
	if err != nil {
		return nil, fmt.Errorf("fsmo show: %w: %s", err, firstLine(stderr))
	}
	self := "CN=" + strings.ToUpper(e.HostName) + ","
	owned := map[string]bool{}
	for line := range strings.SplitSeq(out, "\n") {
		label, rest, ok := strings.Cut(line, " owner:")
		if !ok || !strings.Contains(rest, self) {
			continue
		}
		if role, ok := fsmoSeizeArg[strings.TrimSpace(label)]; ok {
			owned[role] = true
		}
	}
	return owned, nil
}

// splitHost splits an AD host name "<member>-<local>" into its set name and index (member may itself
// contain "-", so it splits on the last one).
func splitHost(host string) (member string, local int, ok bool) {
	before, after, ok := strings.CutLast(host, "-")
	if !ok {
		return "", 0, false
	}
	n, err := strconv.Atoi(after)
	if err != nil {
		return "", 0, false
	}
	return before, n, true
}

// isInsufficientAccess reports whether a samba-tool fsmo transfer failed with the specific LDAP
// insufficient-access error — the deterministic refusal of a DNS-role transfer on a DC that joined a
// restored domain (Q-04). Only this error justifies a forced seize; any other failure (owner unreachable)
// must not, to avoid seizing a role from a live-but-partitioned holder (split-brain).
func isInsufficientAccess(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "insufficient access") ||
		strings.Contains(s, "insufficient_access") ||
		strings.Contains(s, "ldap_insufficient_access") ||
		strings.Contains(s, "00002098") // AD extended error for insufficient access rights
}
