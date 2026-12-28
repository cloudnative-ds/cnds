package directoryctl

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/dcplan"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// serverPresent reports whether a DC's server object exists under CN=Sites in ANY site, not only the
// built-in Default-First-Site-Name. This lifts the hard-coded site assumption so eviction and decommission
// keep working once DCs live in explicit sites (SambaSite).
func (r *EvictReconciler) serverPresent(ctx context.Context, netbios string) (bool, error) {
	es, err := r.LDB.Search(ctx, "CN=Sites,CN=Configuration,"+r.BaseDN, "sub",
		"(&(objectClass=server)(cn="+directory.EscapeFilter(netbios)+"))", "cn")
	if err != nil {
		return false, err
	}
	return len(es) > 0, nil
}

// evictTargetDeclared reports whether deadHost ("<member>-<local>", e.g. dc-1) belongs to a DC set declared
// in the domain spec — the ownership gate for eviction (S-05). It uses the same expansion as the FSMO
// reconciler so the notion of "a DC of this domain" stays consistent.
func evictTargetDeclared(d *sambav1.SambaDomain, deadHost string) bool {
	member, _, ok := splitHost(deadHost)
	if !ok {
		return false
	}
	for _, in := range dcplan.Expand(d.Spec.DCs, dcplan.DefaultName(d)) {
		if in.Member == member {
			return true
		}
	}
	return false
}

// evictTargetInStatus reports whether target (a DC pod name) is still listed in status.domainControllers.
// status is written by the operator through the status subresource, which a principal who can only edit the
// spec or annotations cannot touch — so this is the operator vouching that the target is a DC it manages.
func evictTargetInStatus(d *sambav1.SambaDomain, target string) bool {
	for i := range d.Status.DomainControllers {
		if d.Status.DomainControllers[i].Name == target {
			return true
		}
	}
	return false
}

// EvictReconciler performs the Active Directory half of a DC eviction (V6): when a human sets
// the guarded eviction annotations on the SambaDomain, a surviving DC seizes any FSMO roles the dead DC held
// and removes its directory metadata (`samba-tool domain demote --remove-other-dead-server`, run locally on
// sam.ldb, credential-free). It then stamps the "evicted" annotation so the operator does the Kubernetes
// cleanup. The operator never execs, so this runs in a DC pod.
//
// First cut: only the first DC's agent (hostname ends in "-0") acts, and it cannot evict itself — evicting
// the provision root needs FSMO moved off it first and agent leader election (later increments).
type EvictReconciler struct{ *Env }

// fsmoSeizeArg maps a `samba-tool fsmo show` role label to its `fsmo seize --role` value.
var fsmoSeizeArg = map[string]string{
	"SchemaMasterRole":         "schema",
	"DomainNamingMasterRole":   "naming",
	"RidAllocationMasterRole":  "rid",
	"PdcEmulationMasterRole":   "pdc",
	"InfrastructureMasterRole": "infrastructure",
	"DomainDnsZonesMasterRole": "domaindns",
	"ForestDnsZonesMasterRole": "forestdns",
}

func (r *EvictReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	d := &sambav1.SambaDomain{}
	if err := r.Client.Get(ctx, req.NamespacedName, d); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if d.Name != r.Domain {
		return ctrl.Result{}, nil
	}
	// Explicit decommission of a migration SOURCE DC (a forest DC cnds never managed) takes its own path:
	// the target is a bare server NetBIOS name and there is no Kubernetes cleanup, only the AD side.
	if src := d.Annotations[sambav1.AnnotationDecommissionSource]; src != "" &&
		d.Annotations[sambav1.AnnotationDecommissionSourceConfirm] == sambav1.DecommissionSourceConfirmValue {
		return r.decommissionSource(ctx, d, src)
	}
	target := d.Annotations[sambav1.AnnotationEvictDC]
	if target == "" || d.Annotations[sambav1.AnnotationEvictConfirm] != sambav1.EvictConfirmValue {
		return ctrl.Result{}, nil
	}
	if d.Annotations[sambav1.AnnotationEvicted] == target {
		return ctrl.Result{}, nil // AD metadata already removed; waiting on the operator's k8s cleanup
	}
	// Only the first DC's agent performs the AD cleanup (leader election is a later increment).
	if !strings.HasSuffix(r.HostName, "-0") {
		return ctrl.Result{}, nil
	}
	// Map the DC pod name (corp-dc-1) to its AD host (dc-1) and NetBIOS server name (DC-1).
	deadHost := strings.TrimPrefix(target, d.Name+"-")
	if deadHost == target || deadHost == "" || deadHost == r.HostName {
		return ctrl.Result{}, nil // unrecognised target, or refusing to evict self
	}
	// Authorisation to run remove-other-dead-server (destructive on the directory). Two distinct requesters,
	// two distinct gates — they are not the same concern, so they are not folded into one (S-05):
	//   - Operator-managed retirement (AnnotationEvictManaged == target): a scale-down surplus or the restore's
	//     temporary DC. The operator derived the target name from its own reconcile — it cannot fat-finger it —
	//     and vouches for it by still listing it in status.domainControllers (operator-written, out of reach of
	//     a spec/annotation editor). An anti-typo guard would be noise here, and tying it to spec.dcs is what
	//     dead-locked the restore, whose phaseDemoteTemp drops the temp set before the DC is gone.
	//   - Human eviction (evict-dc set by a person, typically on a dead DC still declared): the strict guard
	//     stands — the DC's set must be declared in spec.dcs — so a mistyped or foreign server name slipped
	//     into the annotation is never removed, even by someone who can edit the SambaDomain.
	if d.Annotations[sambav1.AnnotationEvictManaged] == target {
		if !evictTargetInStatus(d, target) {
			return ctrl.Result{}, nil
		}
	} else if !evictTargetDeclared(d, deadHost) {
		return ctrl.Result{}, nil
	}
	deadNetbios := strings.ToUpper(deadHost)

	if err := r.seizeRolesOf(ctx, deadNetbios); err != nil {
		return ctrl.Result{}, err
	}
	log.Printf("cnds-agent: eviction remove-other-dead-server=%s (by %s)", deadNetbios, r.HostName)
	if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "domain", "demote",
		"--remove-other-dead-server="+deadNetbios, "-H", r.LDB.URL); err != nil {
		// Already removed (a retry) is success: the metadata is gone, which is the goal.
		if !strings.Contains(stderr, "is not an AD DC") {
			return ctrl.Result{}, fmt.Errorf("remove-other-dead-server %s: %w: %s", deadNetbios, err, firstLine(stderr))
		}
	}
	// Verify the server object is actually gone before signalling done. A target that is still alive
	// replicates its own object straight back, undoing the removal; retry until the operator has stopped it
	// (it deletes the pod) and the removal sticks.
	if present, err := r.serverPresent(ctx, deadNetbios); err == nil && present {
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	// remove-other-dead-server drops the DC's objects + repsFrom but leaves its DNS (A, <dsa-guid>._msdcs
	// CNAME, SRV/NS entries) — a known Samba gap that `samba-tool dns cleanup` exists for. Do the equivalent
	// natively over ldapi so no stale record keeps a surviving DC's `drs showrepl` failing. Non-fatal: a DNS
	// hiccup must not wedge the eviction (the objects are already gone, which is what matters for correctness).
	if err := directory.SharedLDAPI(r.LDB.URL).UnregisterDC(deadHost); err != nil {
		log.Printf("cnds-agent: eviction DNS cleanup of %s (continuing): %v", deadHost, err)
	}
	// Prune the replication topology: remove-other-dead-server deletes the DC's object but leaves a repsFrom
	// referencing it on this survivor, so `drs showrepl` keeps reporting one WERR_FILE_NOT_FOUND failure
	// against the now-deleted NTDS object. A KCC run recomputes the topology (a sole DC has no partners) and
	// drops the stale link. Non-fatal — it is cosmetic cleanup, not correctness.
	if _, _, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "drs", "kcc"); err != nil {
		log.Printf("cnds-agent: eviction KCC after removing %s (continuing): %v", deadNetbios, err)
	}
	// Signal the operator that the AD side is done.
	patch := client.MergeFrom(d.DeepCopy())
	if d.Annotations == nil {
		d.Annotations = map[string]string{}
	}
	d.Annotations[sambav1.AnnotationEvicted] = target
	if err := r.Client.Patch(ctx, d, patch); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// decommissionSource finishes a takeover (spec.joinExisting) by retiring a migration SOURCE DC the operator
// never managed: a surviving cnds DC seizes any FSMO role the source still holds and removes its
// directory metadata. It mirrors eviction's AD half but with no Kubernetes cleanup (there is no pod for a
// foreign DC) and a different guard: the target is a bare server NetBIOS name, and it must NOT be one of this
// domain's own managed DCs (that is eviction) nor the acting DC itself. The human confirmation (the caller
// set the confirm annotation) is what authorises the seize of a holder the operator cannot prove is dead —
// the operator never does this on its own. Only the first DC's agent acts (leader).
func (r *EvictReconciler) decommissionSource(ctx context.Context, d *sambav1.SambaDomain, src string) (ctrl.Result, error) {
	if !strings.HasSuffix(r.HostName, "-0") {
		return ctrl.Result{}, nil
	}
	srcNetbios := strings.ToUpper(strings.TrimSpace(src))
	if srcNetbios == "" || srcNetbios == strings.ToUpper(r.HostName) {
		return ctrl.Result{}, nil // never decommission self
	}
	// Refuse a name that is one of THIS domain's own managed DCs — that path is eviction, which has its own
	// lifecycle (Kubernetes cleanup, status handshake). Only a foreign/legacy forest DC belongs here.
	for _, dc := range d.Status.DomainControllers {
		if host := strings.TrimPrefix(dc.Name, d.Name+"-"); strings.ToUpper(host) == srcNetbios {
			return ctrl.Result{}, nil
		}
	}
	// The source must actually exist as a server object: a typo or an already-finished decommission is a no-op.
	if present, err := r.serverPresent(ctx, srcNetbios); err != nil || !present {
		return ctrl.Result{}, nil
	}
	if err := r.seizeRolesOf(ctx, srcNetbios); err != nil {
		return ctrl.Result{}, err
	}
	log.Printf("cnds-agent: source decommission remove-other-dead-server=%s (by %s)", srcNetbios, r.HostName)
	if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "domain", "demote",
		"--remove-other-dead-server="+srcNetbios, "-H", r.LDB.URL); err != nil {
		if !strings.Contains(stderr, "is not an AD DC") { // already gone on a retry is success
			return ctrl.Result{}, fmt.Errorf("remove-other-dead-server %s: %w: %s", srcNetbios, err, firstLine(stderr))
		}
	}
	// A source that is in fact still alive replicates its own object straight back; retry until the admin has
	// truly stopped it and the removal sticks. The seized FSMO roles land on this DC, so FSMORolesConverged
	// clears on the operator's next status read.
	if present, err := r.serverPresent(ctx, srcNetbios); err == nil && present {
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	return ctrl.Result{}, nil
}

// seizeRolesOf seizes every FSMO role currently owned by the dead server (named by its NetBIOS CN), so the
// domain keeps a holder for each. Roles the dead DC did not own are left untouched.
func (r *EvictReconciler) seizeRolesOf(ctx context.Context, deadNetbios string) error {
	out, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "fsmo", "show", "-H", r.LDB.URL)
	if err != nil {
		return fmt.Errorf("fsmo show: %w: %s", err, firstLine(stderr))
	}
	needle := "CN=" + deadNetbios + ","
	for line := range strings.SplitSeq(out, "\n") {
		label, rest, ok := strings.Cut(line, " owner:")
		if !ok || !strings.Contains(rest, needle) {
			continue
		}
		role, ok := fsmoSeizeArg[strings.TrimSpace(label)]
		if !ok {
			continue
		}
		log.Printf("cnds-agent: eviction fsmo seize --force role=%s from dead %s (to %s)", role, deadNetbios, r.HostName)
		if _, se, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "fsmo", "seize", "--role="+role, "--force", "-H", r.LDB.URL); err != nil {
			return fmt.Errorf("fsmo seize %s: %w: %s", role, err, firstLine(se))
		}
	}
	return nil
}
