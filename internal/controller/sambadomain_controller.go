/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math/big"
	"path"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/recorder"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/agent"
	"github.com/cloudnative-ds/cnds/internal/dcplan"
	"github.com/cloudnative-ds/cnds/internal/metrics"
	"github.com/cloudnative-ds/cnds/internal/resources"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

// SambaDomainReconciler reconciles a SambaDomain: one Pod, PVC and Service per DC, managed directly
// (no StatefulSet) so that the operator decides the fate of each DC.
type SambaDomainReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Agent    agent.Client
	Recorder recorder.EventRecorder
	// DefaultImage is the DC image used when spec.image is empty.
	DefaultImage string
	// AgentImage is the operator image, which ships the agent injected into every DC pod.
	AgentImage string
	// ChronyImage is the dedicated chrony (signed MS-SNTP) sidecar image.
	ChronyImage string
	// ClusterDNS is the default DNS forwarder of the DCs.
	ClusterDNS string
	// DirectoryResync is the drift check period of directory resources, passed to Managed DC agents.
	DirectoryResync string
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomains,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomains/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomains/finalizers,verbs=update
// No pods/exec and no Secret read: the operator creates the generated bootstrap Secret,
// deletes Secrets it owns, and talks to DCs only through the read-only agent status API.
// +kubebuilder:rbac:groups="",resources=pods;services;persistentvolumeclaims;configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=create;delete
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates,verbs=get;list;watch;create;update;patch;delete
// Managed domains: the DC ServiceAccount and its RoleBinding to the directory ClusterRole. The operator may
// bind that single ClusterRole (bind, resourceNames) without holding its rights.
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=rolebindings,verbs=get;list;watch;create;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=bind,resourceNames=cnds-dc-directory-role

const (
	shortWait = 3 * time.Second
	wait      = 10 * time.Second
	dc0       = 0 // v0.1: a single DC
	// readyResync re-reconciles a healthy domain periodically to refresh FSMO ownership in the status and the
	// pod labels: an FSMO transfer or seize changes the live directory asynchronously, with no Kubernetes
	// event to wake the operator. It only reads the agents (HTTP) and patches labels on change — no directory
	// write — so the "operator restart writes nothing" invariant (J1) is untouched.
	readyResync = 30 * time.Second
)

// statusResult maps a Status().Update outcome to a reconcile result (Q-13): a benign optimistic-lock
// conflict (another writer touched the object) becomes a clean requeue — the next pass re-reads and
// re-applies — instead of a logged reconcile error. Any other error is returned as-is.
func statusResult(err error) (ctrl.Result, error) {
	if apierrors.IsConflict(err) {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	return ctrl.Result{}, err
}

// Reasons of conditions and events.
const (
	ReasonProvisioning          = "Provisioning"
	ReasonProvisioned           = "Provisioned"
	ReasonAdopted               = "AdoptedExistingVolume"
	ReasonWaitingForAddress     = "WaitingForAddress"
	ReasonWaitingForCertificate = "WaitingForCertificate"
	ReasonWaitingForPod         = "WaitingForPod"
	ReasonReplicationConverging = "ReplicationConverging"
	ReasonScalingDown           = "ScalingDown"
	// annotationHandoffSince timestamps when a surplus DC's graceful FSMO hand-off began, so the scale-down can
	// escalate to a forced removal if the departing DC never hands off (its FSMO endpoint unreachable).
	annotationHandoffSince     = "cnds.dev/handoff-since"
	ReasonAdminSecretMissing   = "AdminSecretMissing"
	ReasonInvalidConfiguration = "InvalidConfiguration"
	ReasonVolumeLost           = "VolumeLost"
	ReasonDomainMismatch       = "DomainMismatch"
	ReasonRestarting           = "RestartingToApplyChanges"
	ReasonReady                = "Ready"
	ReasonNotWeakened          = "MatchesProfile"
	ReasonWeakened             = "OverridesWeakenProfile"
	ReasonLifecycleError       = "LifecycleError"
)

func (r *SambaDomainReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	d := &sambav1.SambaDomain{}
	if err := r.Get(ctx, req.NamespacedName, d); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !d.DeletionTimestamp.IsZero() {
		metrics.ForgetDomain(req.Namespace, req.Name)
		return r.finalize(ctx, d)
	}
	if controllerutil.AddFinalizer(d, resources.Finalizer) {
		if err := r.Update(ctx, d); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}

	before := d.Status.DeepCopy()
	res, err := r.reconcileDomain(ctx, d)
	d.Status.ObservedGeneration = d.Generation
	metrics.RecordDomain(d)
	if !equality.Semantic.DeepEqual(before, &d.Status) {
		if uerr := r.Status().Update(ctx, d); uerr != nil {
			if apierrors.IsConflict(uerr) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, uerr
		}
	}
	if err != nil {
		log.Error(err, "reconcile failed")
	}
	return res, err
}

func (r *SambaDomainReconciler) setCondition(d *sambav1.SambaDomain, t string, s metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&d.Status.Conditions, metav1.Condition{
		Type: t, Status: s, Reason: reason, Message: msg, ObservedGeneration: d.Generation,
	})
}

// notReady sets the domain Ready=False condition. It no longer rewrites the per-DC status list: that is
// owned by reconcileDomain, which rebuilds it per DC each pass (multi-DC).
func (r *SambaDomainReconciler) notReady(d *sambav1.SambaDomain, reason, msg string) {
	r.setCondition(d, sambav1.ConditionReady, metav1.ConditionFalse, reason, msg)
}

// updateDNSStatus points clients at the ready DCs (any DC serves the replicated zone), falling back to the
// first known address before any DC is ready.
func (r *SambaDomainReconciler) updateDNSStatus(d *sambav1.SambaDomain, dcs []sambav1.DomainControllerStatus) {
	var ns []string
	for _, dc := range dcs {
		if dc.Ready && dc.Address != "" {
			ns = append(ns, dc.Address)
		}
	}
	if len(ns) == 0 {
		for _, dc := range dcs {
			if dc.Address != "" {
				ns = []string{dc.Address}
				break
			}
		}
	}
	if len(ns) > 0 {
		d.Status.DNS = sambav1.DNSStatus{Nameservers: ns, CoreDNSStub: resources.CoreDNSStub(d, ns)}
	}
}

// reconcileHibernated frees the domain's compute while keeping all its state: every DC pod is deleted, but its
// PVC, Service and certificate are kept. Clearing spec.hibernation recreates each pod on its existing volume
// (the normal bring-up loop), so the domain resumes from its sysvol and directory database — no reprovision,
// no restore. It deliberately skips eviction, scale-down and the bring-up loop: there are no pods to act on.
func (r *SambaDomainReconciler) reconcileHibernated(ctx context.Context, d *sambav1.SambaDomain) (ctrl.Result, error) {
	pending := false
	for _, inst := range resources.Instances(d) {
		pod := &corev1.Pod{Name: resources.DCName(d, inst), Namespace: d.Namespace}
		if err := r.Delete(ctx, pod); err == nil {
			pending = true // deletion just requested; the pod is still terminating
		} else if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, fmt.Errorf("hibernate: delete DC pod %s: %w", pod.Name, err)
		}
	}
	// The pods are gone; the status shows a domain that holds no running controller but has lost nothing.
	d.Status.DomainControllers = nil
	d.Status.RolesInFlight = nil
	// Health is set at the source to a parked state (not stale OK, not a false Critical): reconcileHealth is
	// not reached while hibernated, so set it here explicitly.
	d.Status.Health = sambav1.HealthHibernated
	d.Status.HealthMessage = "domain hibernated: no running DC by design; PVCs, Services and certificates kept"
	r.setCondition(d, sambav1.ConditionHibernated, metav1.ConditionTrue, "Hibernated",
		"spec.hibernation is set: DC pods deleted; PVCs, Services and certificates kept — clear it to resume from state")
	r.notReady(d, "Hibernated", "domain hibernated: DC pods removed, all state preserved")
	if pending {
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	return ctrl.Result{}, nil
}

func (r *SambaDomainReconciler) reconcileDomain(ctx context.Context, d *sambav1.SambaDomain) (ctrl.Result, error) {
	if msg := validateDCs(d); msg != "" {
		r.notReady(d, ReasonInvalidConfiguration, msg)
		return ctrl.Result{RequeueAfter: wait}, nil
	}
	// Hibernation: free the compute, keep the state. Deletes the DC pods (PVCs/Services/certs kept) and skips
	// the rest of the reconcile. Clearing spec.hibernation falls through to the normal bring-up, which recreates
	// each pod on its existing volume. All-or-nothing for the whole domain.
	if d.Spec.Hibernation {
		return r.reconcileHibernated(ctx, d)
	}
	r.setCondition(d, sambav1.ConditionHibernated, metav1.ConditionFalse, "Running", "spec.hibernation is not set; the domain runs normally")
	// In-cluster health survey, done before the bring-up loop so it is reported even when the loop returns
	// early on a not-ready DC. Returns per-DC reachability for the loop to record.
	reachable := r.reconcileHealth(ctx, d)
	if err := r.ensureAdminSecret(ctx, d); err != nil {
		return ctrl.Result{}, err
	}
	// The domain Service round-robins all DCs; created once.
	domSvc := &corev1.Service{Name: d.Name, Namespace: d.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, domSvc, func() error {
		resources.MutateDomainService(d, domSvc)
		return controllerutil.SetControllerReference(d, domSvc, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("domain service: %w", err)
	}
	// The domain DNS Service: a single external VIP that load-balances DNS across the ready DCs, so clients
	// point one DNS server and keep resolving when a DC dies (fixes the single-DC-DNS SPOF). Default-on.
	dnsSvc := &corev1.Service{Name: resources.DomainDNSServiceName(d), Namespace: d.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, dnsSvc, func() error {
		resources.MutateDomainDNSService(d, dnsSvc)
		return controllerutil.SetControllerReference(d, dnsSvc, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("domain dns service: %w", err)
	}
	// The domain NTP Service: same logic as DNS, a single VIP that spreads signed MS-SNTP across the ready
	// DCs, so clients point one time source and keep syncing when a DC dies. ClusterIP by default. Default-on.
	ntpSvc := &corev1.Service{Name: resources.DomainNTPServiceName(d), Namespace: d.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, ntpSvc, func() error {
		resources.MutateDomainNTPService(d, ntpSvc)
		return controllerutil.SetControllerReference(d, ntpSvc, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("domain ntp service: %w", err)
	}
	// A PodDisruptionBudget keeps a multi-DC domain available during node drains/upgrades (at most one DC
	// evicted at a time). A single DC gets none — it would only block every drain of its only node.
	pdb := &policyv1.PodDisruptionBudget{Name: resources.DCPDBName(d), Namespace: d.Namespace}
	if len(resources.Instances(d)) > 1 {
		if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, pdb, func() error {
			want := resources.DCPodDisruptionBudget(d)
			pdb.Labels, pdb.Spec = want.Labels, want.Spec
			return controllerutil.SetControllerReference(d, pdb, r.Scheme)
		}); err != nil {
			return ctrl.Result{}, fmt.Errorf("dc pdb: %w", err)
		}
	} else if err := client.IgnoreNotFound(r.Delete(ctx, pdb)); err != nil {
		return ctrl.Result{}, fmt.Errorf("dc pdb cleanup: %w", err)
	}
	if err := r.ensureDirectoryAccess(ctx, d); err != nil {
		return ctrl.Result{}, err
	}
	// While a functional-level raise is in progress — DCs rolling to claim the target, then the schema master
	// raising — pause destructive reconciles so no DC is removed mid-raise: a removed or still-old-config DC
	// would hold the lowest DC level below the target (blocking the raise) or, once the domain is raised,
	// refuse to start. Eviction and graceful scale-down resume once the domain reaches the target.
	raising := d.Spec.FunctionalLevel != "" && samba.FLRank(d.Spec.FunctionalLevel) > samba.FLRank(d.Status.FunctionalLevel)
	r.setFunctionalLevelCondition(d)   // visible during the roll (the loop may return early before status refreshes)
	prev := d.Status.DomainControllers // last pass, for join gating and volume-loss vs first-join
	// Keep any DC being scaled down (its per-DC Service still present, but no longer a desired instance) in
	// status for the WHOLE eviction. The agent's evictTargetInStatus gate AND the operator's R-02 guard both
	// authorise its credential-free AD-metadata removal by status membership, so it must not vanish from status —
	// not even on the early returns of the eviction/demotion steps just below. Seed it here, before them (the
	// deferred status write persists it on those returns); the per-DC loop re-adds it on the full path.
	surplusDCs, serr := r.scalingDownDCStatuses(ctx, d, prev, reachable)
	if serr != nil {
		return ctrl.Result{}, serr
	}
	for _, s := range surplusDCs {
		if !slices.ContainsFunc(d.Status.DomainControllers, func(dc sambav1.DomainControllerStatus) bool { return dc.Name == s.Name }) {
			d.Status.DomainControllers = append(d.Status.DomainControllers, s)
		}
	}
	scalingDown := false
	if !raising {
		// A completed eviction (a surviving DC removed the dead DC's AD metadata) is finished on the Kubernetes
		// side here. Done before the per-DC loop so the evicted ordinal is reconciled fresh afterwards.
		if done, err := r.handleEviction(ctx, d); err != nil {
			return ctrl.Result{}, err
		} else if done {
			return ctrl.Result{RequeueAfter: shortWait}, nil
		}
		// Graceful scale-down: a DC dropped from spec.dcs hands its FSMO roles to a survivor, then eviction
		// removes it. This runs BEFORE the per-DC provisioning loop and is deliberately NON-blocking — it records
		// that a scale-down is in progress (scalingDown) but lets the reconcile continue into the loop. Two
		// reasons: (1) a single spec change may both ADD a DC and DROP a role-holding one (e.g. restructuring the
		// sets to pin roles onto a new DC); the departing DC's roles move to the newly added DC, so the loop must
		// still be reached to provision it — blocking here deadlocked, as the hand-off target was never created.
		// (2) Running before the loop, eviction makes progress every cycle regardless of whether a desired DC is
		// momentarily not-ready; the loop's early returns never starve it.
		if pending, err := r.handleGracefulDemotion(ctx, d); err != nil {
			return ctrl.Result{}, err
		} else {
			scalingDown = pending
		}
	}

	// Anti-oscillation (S-10 D): the DC pods carry a fingerprint of the trusted-CA set; advancing it rolls
	// the DCs so their KDCs reload the anchors. Advance ONLY when no roll is already in progress (every DC pod
	// is on the applied revision) — deliberately NOT gated on domain health: a domain unhealthy for an
	// unrelated reason (DC down, replication lag, lost node) must still be able to DROP a CA from the KDCs,
	// e.g. during an incident. Holding during a roll still coalesces a flapping Secret (the revision jumps to
	// the latest once the roll converges). A DC stuck mid-roll is overridden by the force annotation.
	desiredAnchorsRev, err := r.pkiAnchorsRevision(ctx, d)
	if err != nil {
		return ctrl.Result{}, err
	}
	anchorsRev := d.Status.AppliedPKIAnchorsRevision
	if desiredAnchorsRev != anchorsRev {
		rolling, perr := r.anchorsRollInProgress(ctx, d, anchorsRev)
		if perr != nil {
			return ctrl.Result{}, perr
		}
		forced := d.Annotations[resources.AnnotationForceAnchorsRev] != ""
		if anchorsRev == "" || !rolling || forced {
			anchorsRev = desiredAnchorsRev
		}
	}
	d.Status.AppliedPKIAnchorsRevision = anchorsRev
	// Never let the directory/KDC gap be silent: surface that the set changed but the DCs have not all reloaded.
	if desiredAnchorsRev != anchorsRev {
		r.setCondition(d, sambav1.ConditionPKIAnchorsPending, metav1.ConditionTrue, "AnchorsReloadPending",
			"trusted-CA set changed; a DC roll to reload the KDC anchors is in progress or blocked (set annotation "+resources.AnnotationForceAnchorsRev+" to force)")
	} else {
		r.setCondition(d, sambav1.ConditionPKIAnchorsPending, metav1.ConditionFalse, "AnchorsCurrent", "DC KDCs carry the current trusted-CA set")
	}
	// Surface the KDC-certificate enrollment (spec.pkinit.caIssuance) on the domain itself — best-effort, so a
	// transient pod-list failure never blocks the reconcile; the condition catches up next cycle.
	_ = r.reconcileKDCCertCondition(ctx, d)

	dcs := append([]sambav1.DomainControllerStatus(nil), surplusDCs...) // scaling-down DCs stay listed until evicted
	seed := ""                                                          // address of the provision root, which additional DCs resolve the realm through and join
	dnsAllHealthy, dnsFailure := true, ""                               // aggregate of each ready DC's own DNS self-check
	fsmoHolders := map[string]string{}                                  // role -> owning server CN (domain-wide, incl. an unmanaged migration source)

	// Bring DCs up one at a time: the provision root (overall order 0) provisions, then each additional DC
	// joins only after the previous one is ready. A DC that is not ready stops the pass so the next DC is not
	// started before it (V6 multi-DC).
	for _, inst := range resources.Instances(d) {
		var fsmoRoles []string
		var domainFL string
		var dnsHealthy bool
		var dnsErr string
		var joinReady bool
		var joinPath string
		var ntAuthOrphans []string
		var gpoOrphans []string
		var gpoDetails []sambav1.UnmanagedGPO
		var adminExpiry int64
		var dcFsmoHolders map[string]string
		ready, address, res, err := r.reconcileDC(ctx, d, inst, seed, prev, anchorsRev, &fsmoRoles, &domainFL, &dnsHealthy, &dnsErr, &joinReady, &joinPath, &ntAuthOrphans, &gpoOrphans, &gpoDetails, &adminExpiry, &dcFsmoHolders)
		if err != nil {
			return ctrl.Result{}, err
		}
		// domain-wide and identical per DC; any reporter fills it
		maps.Copy(fsmoHolders, dcFsmoHolders)
		// The schema master's agent reports the authoritative domain functional level (it is the DC that
		// performs the raise); use it for status and for gating destructive reconciles next pass.
		if domainFL != "" && slices.Contains(fsmoRoles, "schema") {
			d.Status.FunctionalLevel = domainFL
		}
		// The PDC holder is the single directory writer, so it is the authoritative source of join-infra
		// readiness (S-08). Record it domain-wide for the file-server controller to gate on.
		if slices.Contains(fsmoRoles, "pdc") {
			d.Status.JoinInfraReady, d.Status.JoinAccountPath = joinReady, joinPath
			// NTAuth orphans are a domain-wide fact the PDC holder reports; surface them as ONE durable
			// condition on the SambaDomain (point-3), visible even with no SambaTrustedCA. Never auto-removed.
			setNTAuthUnmanagedCondition(d, ntAuthOrphans)
			// Likewise GPOs owned by no SambaGroupPolicy: one durable condition, reported not removed (#3).
			setUnmanagedGPOsCondition(d, gpoOrphans)
			d.Status.UnmanagedGPOs = gpoOrphans       // machine-readable list for a console (alongside the condition)
			d.Status.UnmanagedGPODetails = gpoDetails // links + decoded registry + CSEs, for lossless adoption
			r.warnAdminPasswordExpiry(d, adminExpiry)
		}
		st := sambav1.DomainControllerStatus{
			Name: resources.DCName(d, inst), Hostname: resources.DCFQDN(d, inst), NetbiosName: resources.DCNetbiosName(d, inst), Ready: ready, Address: address,
			Provisioned: ready || prevProvisioned(prev, resources.DCName(d, inst)), // sticky, keyed by name (Q-08)
			FSMORoles:   fsmoRoles,                                                 // read from the live directory by the DC's agent, not assumed (V6)
			Reachable:   reachable[resources.DCName(d, inst)],                      // in-cluster liveness (operator -> agent)
		}
		dcs = append(dcs, st)
		d.Status.DomainControllers = dcs
		r.updateDNSStatus(d, dcs)
		if !ready {
			return res, nil
		}
		if !dnsHealthy {
			dnsAllHealthy = false
			if dnsErr != "" && dnsFailure == "" {
				dnsFailure = fmt.Sprintf("DC %s: %s", resources.DCName(d, inst), dnsErr)
			}
		}
		if inst.Global == dc0 && address != "" {
			seed = address
		}
	}
	// Settled FSMO roles never show a duplicate: a role whose per-DC views disagree mid-move is reported in
	// status.rolesInFlight instead, not on two DCs. Settled + in-flight cover the seven roles exactly once.
	d.Status.RolesInFlight = splitFSMOStatus(dcs, dcplan.Assign(d.Spec.DCs, dcplan.DefaultName(d)))
	d.Status.DomainControllers = dcs
	r.setFunctionalLevelCondition(d)            // re-evaluate with the level the schema master just reported (flip to AtTarget)
	r.setFSMOConvergedCondition(d, fsmoHolders) // make a stuck FSMO transfer visible instead of silently reporting Ready/OK
	// Surface DNS self-registration health as its own condition (not Ready): a broken registration must be
	// visible without pulling an otherwise-serving DC from the Service.
	switch {
	case dnsAllHealthy:
		r.setCondition(d, sambav1.ConditionDNSRegistered, metav1.ConditionTrue, "DNSRegistered", "every DC resolves its own A and _ldap._tcp SRV records")
	case dnsFailure != "":
		r.setCondition(d, sambav1.ConditionDNSRegistered, metav1.ConditionFalse, "DNSRegistrationFailed", dnsFailure)
	default:
		r.setCondition(d, sambav1.ConditionDNSRegistered, metav1.ConditionUnknown, "DNSChecking", "waiting for DC DNS registration to converge")
	}
	if scalingDown {
		// A graceful scale-down is in progress (handleGracefulDemotion ran before the loop): a departing DC is
		// handing off its FSMO roles, or awaiting eviction. The domain is not Ready until it completes — the
		// ScalingDown condition that handler set stays authoritative — but the loop above still ran, so any DC the
		// same spec change added has been provisioned to receive the roles.
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	r.setCondition(d, sambav1.ConditionReady, metav1.ConditionTrue, ReasonReady, "all domain controllers are ready")
	return ctrl.Result{RequeueAfter: readyResync}, nil
}

// partitionFSMORoles enforces the status invariant that each of the seven FSMO roles is reported on exactly
// one DC. For each role: if a single DC claims it, keep it there; on a transient conflict (several claim it)
// or gap (none does), the role is placed on the DC the plan designates. The result is always a partition of
// dcplan.Roles7 — the status never shows a role twice or drops one while a move replicates. It mutates dcs.
// splitFSMOStatus sets each DC's SETTLED FSMO roles (never a duplicate across DCs) and returns the roles
// currently in flight, for status.rolesInFlight. Per-DC self-reports can disagree mid-move; a role claimed
// by a single DC is settled there, one with a conflicting or empty claimer set is reported as moving toward
// its planned owner. Settled roles plus in-flight roles cover the seven roles exactly once.
func splitFSMOStatus(dcs []sambav1.DomainControllerStatus, assign map[string]int) []sambav1.FSMORoleMove {
	claims := make([][]string, len(dcs))
	for i, dc := range dcs {
		claims[i] = dc.FSMORoles
	}
	settled, inFlight := dcplan.SplitFSMO(claims, assign)
	for i := range dcs {
		dcs[i].FSMORoles = settled[i]
	}
	name := func(idx int) string {
		if idx >= 0 && idx < len(dcs) {
			return dcs[idx].Name
		}
		return ""
	}
	moves := make([]sambav1.FSMORoleMove, 0, len(inFlight))
	for _, m := range inFlight {
		moves = append(moves, sambav1.FSMORoleMove{Role: m.Role, PreviousHolder: name(m.Prev), NextHolder: name(m.Next)})
	}
	return moves
}

// setFunctionalLevelCondition reflects the raise toward spec.functionalLevel in the RaisingFunctionalLevel
// condition: Raising while the live level is below the target, AtTarget once reached, DowngradeRejected when a
// smaller level is asked (AD cannot lower a functional level).
func (r *SambaDomainReconciler) setFunctionalLevelCondition(d *sambav1.SambaDomain) {
	lvl := d.Spec.FunctionalLevel
	if lvl == "" {
		return
	}
	cur := d.Status.FunctionalLevel
	switch {
	case samba.FLRank(lvl) > samba.FLRank(cur):
		from := "unknown"
		if cur != "" {
			from = cur
		}
		r.setCondition(d, sambav1.ConditionRaisingFunctionalLevel, metav1.ConditionTrue, "Raising",
			fmt.Sprintf("raising domain functional level from %s to %s", from, lvl))
	case samba.FLRank(lvl) < samba.FLRank(cur):
		r.setCondition(d, sambav1.ConditionRaisingFunctionalLevel, metav1.ConditionFalse, "DowngradeRejected",
			fmt.Sprintf("functionalLevel %s is below the current level %s; AD cannot lower a functional level", lvl, cur))
	default:
		r.setCondition(d, sambav1.ConditionRaisingFunctionalLevel, metav1.ConditionFalse, "AtTarget",
			fmt.Sprintf("domain is at functional level %s", cur))
	}
}

// fsmoConvergeGrace is how long a role may sit in flight (a graceful transfer in progress) before the
// FSMORolesConverged condition escalates from Converging to TransferBlocked. A normal transfer settles in
// seconds; staying in flight this long means the current holder is unreachable or gone.
const fsmoConvergeGrace = 10 * time.Minute

// setFSMOConvergedCondition surfaces FSMO convergence as its own condition (separate from Ready, like DNS):
// a role mid-move must be visible without taking an otherwise-serving DC out of the Service. The operator
// keeps retrying the graceful transfer (it never seizes a possibly-live holder), so a transient
// outage self-heals; this condition just makes a stuck transfer loud instead of reporting Ready/OK while
// roles sit in flight forever. Blocked vs Converging is told from how long the condition has been False:
// setCondition keeps the same lastTransitionTime while the status stays False, so it measures the whole
// in-flight stretch without a separate timestamp field.
func (r *SambaDomainReconciler) setFSMOConvergedCondition(d *sambav1.SambaDomain, holders map[string]string) {
	if len(d.Status.RolesInFlight) == 0 {
		r.setCondition(d, sambav1.ConditionFSMORolesConverged, metav1.ConditionTrue, "Converged",
			"every FSMO role is on its planned holder")
		return
	}
	moves := make([]string, 0, len(d.Status.RolesInFlight))
	for _, m := range d.Status.RolesInFlight {
		from := m.PreviousHolder
		// A role whose current holder is not one of this domain's managed DCs (a migration source) has no
		// PreviousHolder in status — name it from the live directory (holders), as the DN the console reads
		// (CN=NTDS Settings,CN=<server>) so an admin can decommission it without hunting through fsmo show.
		if from == "" {
			if h := holders[m.Role]; h != "" {
				from = "CN=NTDS Settings,CN=" + h
			} else {
				from = "an unmanaged or removed DC"
			}
		}
		moves = append(moves, fmt.Sprintf("%s (%s → %s)", m.Role, from, m.NextHolder))
	}
	moving := strings.Join(moves, ", ")
	existing := meta.FindStatusCondition(d.Status.Conditions, sambav1.ConditionFSMORolesConverged)
	blocked := existing != nil && existing.Status == metav1.ConditionFalse &&
		time.Since(existing.LastTransitionTime.Time) > fsmoConvergeGrace
	if blocked {
		r.setCondition(d, sambav1.ConditionFSMORolesConverged, metav1.ConditionFalse, "TransferBlocked",
			fmt.Sprintf("FSMO role(s) stuck in flight for over %s: %s — the current holder is unreachable or gone. "+
				"The operator keeps retrying the graceful transfer but never seizes a possibly-live holder; "+
				"if the holder is permanently gone (e.g. a migration source removed before the transfer finished), "+
				"decommission it explicitly so a surviving DC seizes the role.", fsmoConvergeGrace, moving))
		return
	}
	r.setCondition(d, sambav1.ConditionFSMORolesConverged, metav1.ConditionFalse, "Converging",
		"FSMO role(s) moving to their planned holder: "+moving)
}

// scalingDownDCStatuses returns a status entry for each DC being scaled down — its per-DC Service still exists
// but it is no longer a desired instance. Keeping these in status.domainControllers for the whole eviction is
// what lets the agent (evictTargetInStatus) and the operator (R-02) authorise the credential-free AD-metadata
// removal by status membership; the Service is the stable anchor (created at provision, removed only in
// eviction phase 2). Entries carry identity from prev but no FSMO roles (handed off to a survivor before removal).
func (r *SambaDomainReconciler) scalingDownDCStatuses(ctx context.Context, d *sambav1.SambaDomain, prev []sambav1.DomainControllerStatus, reachable map[string]bool) ([]sambav1.DomainControllerStatus, error) {
	desired := map[string]bool{}
	for _, inst := range resources.Instances(d) {
		desired[resources.DCName(d, inst)] = true
	}
	var dcSvcs corev1.ServiceList
	if err := r.List(ctx, &dcSvcs, client.InNamespace(d.Namespace), client.MatchingLabels{
		resources.LabelDomain: d.Name, resources.LabelRole: "dc",
	}); err != nil {
		return nil, err
	}
	var out []sambav1.DomainControllerStatus
	for i := range dcSvcs.Items {
		name := dcSvcs.Items[i].Labels[resources.LabelDC]
		if name == "" || desired[name] {
			continue
		}
		st := sambav1.DomainControllerStatus{Name: name, Provisioned: prevProvisioned(prev, name), Reachable: reachable[name]}
		for j := range prev {
			if prev[j].Name == name {
				st.Hostname, st.NetbiosName, st.Address = prev[j].Hostname, prev[j].NetbiosName, prev[j].Address
				break
			}
		}
		out = append(out, st)
	}
	// Keep the eviction target listed even once its Service is gone (phase 1 deletes it to release the LB IP
	// for the surviving DC): the agent's evictTargetInStatus gate needs it, and the restore's DemoteTemp must
	// not see it vanish before the AD metadata is actually removed. Drop it only once a survivor signalled the
	// removal (the "evicted" annotation), which is also when phase 2 clears the eviction annotations.
	if t := d.Annotations[sambav1.AnnotationEvictDC]; t != "" && !desired[t] && d.Annotations[sambav1.AnnotationEvicted] != t &&
		!slices.ContainsFunc(out, func(dc sambav1.DomainControllerStatus) bool { return dc.Name == t }) {
		st := sambav1.DomainControllerStatus{Name: t, Provisioned: prevProvisioned(prev, t), Reachable: reachable[t]}
		for j := range prev {
			if prev[j].Name == t {
				st.Hostname, st.NetbiosName, st.Address = prev[j].Hostname, prev[j].NetbiosName, prev[j].Address
				break
			}
		}
		out = append(out, st)
	}
	return out, nil
}

// handleEviction completes a guarded DC eviction on the Kubernetes side once a surviving DC has removed the
// dead DC's AD metadata (the "evicted" annotation). It deletes the DC's Pod, PVC and Service, drops it from
// the status, and clears the eviction annotations. The per-DC loop then reconciles that ordinal fresh: a
// re-join if replicas still include it, or nothing if the user also lowered replicas.
func (r *SambaDomainReconciler) handleEviction(ctx context.Context, d *sambav1.SambaDomain) (bool, error) {
	target := d.Annotations[sambav1.AnnotationEvictDC]
	if target == "" || d.Annotations[sambav1.AnnotationEvictConfirm] != sambav1.EvictConfirmValue {
		return false, nil
	}
	// Eviction is a removal: the target must no longer be a desired DC (its set/count was lowered), so the
	// per-DC loop never recreates it. (Removing a live member while keeping it in spec is not eviction.)
	for _, inst := range resources.Instances(d) {
		if resources.DCName(d, inst) == target {
			return false, nil
		}
	}
	// R-02: the target must be one of THIS domain's own DCs — not an arbitrary object name in the namespace.
	// Deleting Pod/PVC/Service by the raw annotation value alone would otherwise let whoever can annotate the
	// SambaDomain delete a file server, a CES pod, or another domain's DC and its volume. Operator-side
	// counterpart of the agent's evictTargetDeclared guard (S-05). Recognised three ways: (1) recorded in
	// status; (2) a live Pod carrying this domain's DC labels — a DC being scaled down may already have been
	// dropped from status by the per-DC loop (which emits only desired DCs) yet still be a real DC of this
	// domain; (3) phase 2 of an eviction whose phase 1 already validated the target (the "evicted" marker is set
	// by a surviving DC's agent, under S-05, only for a real declared DC — and by then the target Pod is gone).
	known := slices.ContainsFunc(d.Status.DomainControllers, func(dc sambav1.DomainControllerStatus) bool { return dc.Name == target }) ||
		d.Annotations[sambav1.AnnotationEvicted] == target
	if !known {
		// The DC's Service carries this domain's DC labels and lives the DC's whole lifecycle — created at
		// provision, deleted only in phase 2 below (after this check) — so it still identifies the target as our
		// own DC in the window where the Pod is already gone (phase 1 deleted it) but status no longer lists it.
		var svc corev1.Service
		if err := r.Get(ctx, client.ObjectKey{Namespace: d.Namespace, Name: target}, &svc); err == nil {
			known = svc.Labels[resources.LabelDomain] == d.Name && svc.Labels[resources.LabelRole] == "dc"
		} else if !apierrors.IsNotFound(err) {
			return false, err
		}
	}
	if !known {
		r.setCondition(d, "EvictionRefused", metav1.ConditionTrue, "UnknownTarget",
			fmt.Sprintf("eviction target %q is not a domain controller of this domain", target))
		return false, nil
	}
	del := func(o client.Object) error {
		if err := r.Delete(ctx, o); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		return nil
	}
	pod := &corev1.Pod{Name: target, Namespace: d.Namespace}
	// Phase 1: stop the target DC before any metadata removal. A live DC would otherwise replicate its own
	// server object back to the surviving DC right after the removal, undoing it. Once its pod is gone it is
	// effectively dead and `remove-other-dead-server` (run by a surviving DC's agent) sticks.
	if d.Annotations[sambav1.AnnotationEvicted] != target {
		if err := del(pod); err != nil {
			return false, err
		}
		// Release the target's per-DC Service now too, not only in phase 2. It holds the DC's LoadBalancer VIP;
		// the restore's final DC reclaims the ORIGINAL name+IP and needs that VIP, so on a single-address pool
		// the temp DC's Service must free it or the final DC's Service stays <pending>, the final DC never
		// becomes ready, and the eviction (which runs on that surviving final DC) can never complete —
		// a circular deadlock. The target stays in status.domainControllers by the evict-dc annotation
		// (scalingDownDCStatuses), so the agent's evictTargetInStatus gate still authorises the metadata removal
		// even though the Service is gone.
		if err := del(&corev1.Service{Name: target, Namespace: d.Namespace}); err != nil {
			return false, err
		}
		// Do NOT block the reconcile here (return false, not done): the AD cleanup is performed by a SURVIVING
		// DC's agent, so the per-DC loop downstream must still run to (re)create a survivor that is momentarily
		// down — otherwise a scale-down that also restarts the survivor (its role set changed) deadlocks: the
		// survivor is deleted for the restart, the eviction waits for its agent, and that agent never comes back
		// because the loop was never reached. Same rationale as handleGracefulDemotion being non-blocking. The
		// "evicted" marker set by the survivor's agent still gates Phase 2, preserving the dead-first ordering;
		// the loop's requeue keeps polling.
		return false, nil
	}
	// Phase 2: AD metadata is gone; remove the rest of the target's Kubernetes footprint and the status/
	// annotations.
	objs := []client.Object{pod, &corev1.Service{Name: target, Namespace: d.Namespace}}
	// Respect reclaimPolicy (R-02): keep the evicted DC's volume when the domain's storage is Retain, like a
	// deleted DC elsewhere; only Delete removes the PVC.
	if d.Spec.Storage.ReclaimPolicy != sambav1.ReclaimRetain {
		objs = append(objs, &corev1.PersistentVolumeClaim{Name: target, Namespace: d.Namespace})
	}
	for _, o := range objs {
		if err := del(o); err != nil {
			return false, err
		}
	}
	d.Status.DomainControllers = slices.DeleteFunc(d.Status.DomainControllers, func(dc sambav1.DomainControllerStatus) bool {
		return dc.Name == target
	})
	delete(d.Annotations, sambav1.AnnotationEvictDC)
	delete(d.Annotations, sambav1.AnnotationEvictConfirm)
	delete(d.Annotations, sambav1.AnnotationEvicted)
	delete(d.Annotations, sambav1.AnnotationEvictManaged)
	if err := r.Update(ctx, d); err != nil {
		return false, err
	}
	if err := r.Status().Update(ctx, d); err != nil {
		return false, err
	}
	r.Recorder.Eventf(d, nil, corev1.EventTypeNormal, "DCEvicted", "DCEvicted", "evicted dead DC %s (AD metadata and Kubernetes resources removed)", target)
	return true, nil
}

// handleGracefulDemotion retires a DC that is no longer in spec.dcs (a scale-down), gracefully. Self-demote
// (`samba-tool domain demote` on the DC itself) is not possible in our model — it needs Domain-Admin rights
// the in-pod machine account lacks (and we do not ship admin creds to DC pods). So instead:
// the FSMO reconciler transfers the departing DC's roles to a survivor *while it is still alive* (graceful,
// no data risk); once it holds no role, the operator retires it through the removal flow (handleEviction),
// where a survivor clears its AD metadata locally against sam.ldb — the one mechanism that needs neither
// admin creds nor elevated network auth. One surplus DC is handled at a time. Returns pending=true while a
// surplus DC remains, so the domain is not marked Ready mid-scale-down.
func (r *SambaDomainReconciler) handleGracefulDemotion(ctx context.Context, d *sambav1.SambaDomain) (bool, error) {
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(d.Namespace), client.MatchingLabels{
		resources.LabelDomain: d.Name, resources.LabelRole: "dc",
	}); err != nil {
		return false, err
	}
	desired := map[string]bool{}
	for _, inst := range resources.Instances(d) {
		desired[resources.DCName(d, inst)] = true
	}
	for i := range pods.Items {
		pod := &pods.Items[i]
		if desired[pod.Name] || pod.DeletionTimestamp != nil {
			continue
		}
		// A surplus DC. Wait until the FSMO reconciler has moved its roles to a survivor (graceful handoff
		// while it is still up), then hand it to the removal flow.
		//
		// The gate reads the SURVIVORS' authoritative self-reports, not the departing DC's own view: a DC on
		// its way out may lag — most sharply a restore's temporary DC, whose replication to the final DC can
		// never converge (it is about to be destroyed) — and keep claiming roles it has already transferred.
		// Eviction clears the departing DC's AD metadata locally on a survivor, so its stale self-view is moot;
		// what matters for data safety is that a survivor already holds every role. (A departing DC that still
		// genuinely holds a role blocks this: no survivor claims it, so handedOff stays false.)
		survivorRoles := map[string]bool{}
		for j := range pods.Items {
			sp := &pods.Items[j]
			if !desired[sp.Name] || sp.DeletionTimestamp != nil {
				continue
			}
			if sst, serr := r.Agent.Status(ctx, sp); serr == nil {
				for _, role := range sst.FSMORoles {
					survivorRoles[role] = true
				}
			}
		}
		handedOff := true
		for _, role := range dcplan.Roles7 {
			if !survivorRoles[role] {
				handedOff = false
				break
			}
		}
		if d.Annotations == nil {
			d.Annotations = map[string]string{}
		}
		if !handedOff {
			// Prefer a graceful transfer: the FSMO reconciler pulls the departing DC's roles to a survivor while
			// it is still up. But a departing DC whose FSMO endpoint is unreachable — e.g. a freshly-joined DC
			// whose Kerberos has not settled — can never hand off by transfer (WERR_GEN_FAILURE), and the
			// reconciler refuses to seize a possibly-live owner, so the scale-down would otherwise
			// stall forever. After a bounded graceful window, escalate to eviction: the DC is surplus (the
			// operator chose to remove it), and eviction STOPS its pod before a survivor seizes the remaining
			// roles — so there is no live owner left to split-brain against (unlike the transient-partition case
			// the no-auto-seize rule guards against).
			const gracefulHandoffWindow = 4 * time.Minute
			escalate := false
			switch since := d.Annotations[annotationHandoffSince]; since {
			case "":
				d.Annotations[annotationHandoffSince] = time.Now().UTC().Format(time.RFC3339)
				if err := r.Update(ctx, d); err != nil {
					return false, err
				}
			default:
				if t, perr := time.Parse(time.RFC3339, since); perr == nil && time.Since(t) >= gracefulHandoffWindow {
					escalate = true
				}
			}
			if !escalate {
				r.setCondition(d, sambav1.ConditionReady, metav1.ConditionFalse, ReasonScalingDown,
					fmt.Sprintf("DC %s is handing off its FSMO roles before removal", pod.Name))
				return true, nil
			}
			r.Recorder.Eventf(d, nil, corev1.EventTypeWarning, "DCScaleDown", "DCScaleDown",
				"DC %s did not hand off its FSMO roles within %s (owner unreachable); forcing removal — a survivor seizes the roles once its pod stops", pod.Name, gracefulHandoffWindow)
		}
		delete(d.Annotations, annotationHandoffSince)
		d.Annotations[sambav1.AnnotationEvictDC] = pod.Name
		d.Annotations[sambav1.AnnotationEvictConfirm] = sambav1.EvictConfirmValue
		// Operator-raised eviction (this surplus DC, including the restore's temporary DC which reaches here
		// once its set leaves spec.dcs): mark it managed so the agent authorises removal by status membership
		// rather than the human spec-declared guard — the operator computed this name, it is not a human typo.
		d.Annotations[sambav1.AnnotationEvictManaged] = pod.Name
		if err := r.Update(ctx, d); err != nil {
			return false, err
		}
		r.Recorder.Eventf(d, nil, corev1.EventTypeNormal, "DCScaleDown", "DCScaleDown", "retiring DC %s after FSMO handoff (scale-down)", pod.Name)
		return true, nil
	}
	return false, nil
}

// reconcileDC drives one DC toward ready: its Service, config, certificate, volume and pod. The provision
// root (overall order 0) provisions (or restores) a fresh domain; an additional DC joins through seed (the
// root's address). It returns whether the DC is ready and its Service address; a not-ready return carries a
// requeue result. On the ready path it fills *fsmoOut with the FSMO roles the DC's agent reports owning and
// mirrors them onto the pod's labels; while the DC is not ready it owns no roles for reporting.
// setNTAuthUnmanagedCondition records, as one durable condition on the SambaDomain, the NTAuth certificates
// owned by no SambaTrustedCA — trusted but unmanaged (added by hand or left from Detached). It replaces the
// per-SambaTrustedCA condition (point-3): one place, visible even with zero SambaTrustedCA. Never auto-removed.
func setNTAuthUnmanagedCondition(d *sambav1.SambaDomain, orphans []string) {
	cond := metav1.Condition{Type: "NTAuthUnmanaged", ObservedGeneration: d.Generation}
	if len(orphans) == 0 {
		cond.Status, cond.Reason = metav1.ConditionFalse, "AllManaged"
		cond.Message = "every NTAuth certificate is owned by a SambaTrustedCA"
	} else {
		short := make([]string, 0, len(orphans))
		for _, t := range orphans {
			if len(t) > 16 {
				t = t[:16]
			}
			short = append(short, t)
		}
		cond.Status, cond.Reason = metav1.ConditionTrue, "UnmanagedPresent"
		cond.Message = fmt.Sprintf("%d NTAuth certificate(s) trusted but owned by no SambaTrustedCA (thumbprint prefixes: %s); left in place for an admin to review/remove",
			len(short), strings.Join(short, ", "))
	}
	meta.SetStatusCondition(&d.Status.Conditions, cond)
}

// setUnmanagedGPOsCondition records, as one durable condition on the SambaDomain, the group policies present
// in the directory but owned by no SambaGroupPolicy (gpo-ou-findings #3): a GPO created out of band that still
// applies to clients yet is invisible to GitOps. Reported for an admin to review — never auto-removed.
func setUnmanagedGPOsCondition(d *sambav1.SambaDomain, unmanaged []string) {
	cond := metav1.Condition{Type: "GPOUnmanaged", ObservedGeneration: d.Generation}
	if len(unmanaged) == 0 {
		cond.Status, cond.Reason = metav1.ConditionFalse, "AllManaged"
		cond.Message = "every group policy is owned by a SambaGroupPolicy"
	} else {
		cond.Status, cond.Reason = metav1.ConditionTrue, "UnmanagedPresent"
		cond.Message = fmt.Sprintf("%d group polic(y/ies) present in the directory but owned by no SambaGroupPolicy (%s); created out of band — left in place for an admin to review/import/remove",
			len(unmanaged), strings.Join(unmanaged, ", "))
	}
	meta.SetStatusCondition(&d.Status.Conditions, cond)
}

// warnAdminPasswordExpiry raises (or clears) the AdministratorPasswordExpiring condition (R-06 sibling).
// A generated Administrator password is set never-expire by the agent, so this only fires for an
// admin-provided one (adminPasswordSecretRef): the operator never changes the admin's rotation policy, it
// just surfaces the date — on new and already-provisioned domains alike — so the admin can act, rather than
// backups and restores failing silently one morning. filetime is the AD password-expiry (100ns since 1601).
func (r *SambaDomainReconciler) warnAdminPasswordExpiry(d *sambav1.SambaDomain, filetime int64) {
	const neverFiletime = int64(9223372036854775807)
	if d.Spec.AdminPasswordSecretRef == nil || filetime <= 0 || filetime == neverFiletime {
		meta.RemoveStatusCondition(&d.Status.Conditions, "AdministratorPasswordExpiring")
		return
	}
	exp := time.Unix(filetime/10_000_000-11_644_473_600, 0).UTC()
	if time.Until(exp) > 7*24*time.Hour {
		meta.RemoveStatusCondition(&d.Status.Conditions, "AdministratorPasswordExpiring")
		return
	}
	r.setCondition(d, "AdministratorPasswordExpiring", metav1.ConditionTrue, "Expiring",
		fmt.Sprintf("the admin-provided Administrator password expires on %s; rotate it or extend your policy (the operator leaves an admin-provided password untouched). Backup, restore and Detached join authenticate as Administrator.", exp.Format("2006-01-02")))
}

// prevProvisioned reports whether the DC named name was Provisioned on the previous pass. It is keyed by
// name rather than by global index (Q-08): reordering or removing a DC set shifts the indices, which would
// otherwise carry one DC's sticky Provisioned flag (and its data-loss semantics) onto a different DC.
func prevProvisioned(prev []sambav1.DomainControllerStatus, name string) bool {
	for i := range prev {
		if prev[i].Name == name {
			return prev[i].Provisioned
		}
	}
	return false
}

// joinSeedFor is the DC address recorded in a DC's bootstrap config as its seed. For the joinExisting root
// (dc0 taking over an existing forest) it is the source at JoinExisting.DCAddresses[0], so the agent pins the
// KDC there and can read the forest's functional level to match it on the join; otherwise it is the
// provision-root seed passed in (empty for a fresh dc0, dc0's address for additional DCs).
func joinSeedFor(d *sambav1.SambaDomain, inst resources.DCInstance, seed string) string {
	if inst.Global == dc0 && d.Spec.JoinExisting != nil && d.Status.DomainSID == "" {
		return d.Spec.JoinExisting.DCAddresses[0]
	}
	return seed
}

func (r *SambaDomainReconciler) reconcileDC(ctx context.Context, d *sambav1.SambaDomain, inst resources.DCInstance, seed string, prev []sambav1.DomainControllerStatus, anchorsRev string, fsmoOut *[]string, domainFLOut *string, dnsHealthyOut *bool, dnsErrOut *string, joinReadyOut *bool, joinPathOut *string, ntAuthOrphansOut *[]string, gpoOrphansOut *[]string, gpoDetailsOut *[]sambav1.UnmanagedGPO, adminExpiryOut *int64, fsmoHoldersOut *map[string]string) (bool, string, ctrl.Result, error) {
	dcSvc := &corev1.Service{Name: resources.DCName(d, inst), Namespace: d.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, dcSvc, func() error {
		resources.MutateDCService(d, inst, dcSvc)
		return controllerutil.SetControllerReference(d, dcSvc, r.Scheme)
	}); err != nil {
		return false, "", ctrl.Result{}, fmt.Errorf("DC service: %w", err)
	}
	address := resources.ServiceAddress(d, dcSvc)
	if address == "" {
		r.notReady(d, ReasonWaitingForAddress, fmt.Sprintf("waiting for an address on service %s", dcSvc.Name))
		return false, "", ctrl.Result{RequeueAfter: shortWait}, nil
	}

	forwarders := d.Spec.DNS.Forwarders
	if len(forwarders) == 0 && r.ClusterDNS != "" {
		forwarders = []string{r.ClusterDNS}
	}
	cfg := resources.SambaConfig(d, inst, address, forwarders)
	smbConf, weak, err := samba.Render(cfg)
	if err != nil {
		r.notReady(d, ReasonInvalidConfiguration, err.Error())
		return false, address, ctrl.Result{}, nil // waits for a spec change
	}
	r.reportWeakening(d, weak)

	cm := &corev1.ConfigMap{Name: resources.ConfigMapName(d, inst), Namespace: d.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		want := resources.ConfigMap(d, inst, smbConf, resources.BootstrapJSON(d, inst, address, joinSeedFor(d, inst, seed), cfg))
		cm.Labels, cm.Data = want.Labels, want.Data
		return controllerutil.SetControllerReference(d, cm, r.Scheme)
	}); err != nil {
		return false, address, ctrl.Result{}, fmt.Errorf("config map: %w", err)
	}

	revision, certReady, err := r.ensureCertificate(ctx, d, inst, address)
	if err != nil {
		return false, address, ctrl.Result{}, err
	}
	if !certReady {
		r.notReady(d, ReasonWaitingForCertificate, fmt.Sprintf("waiting for cert-manager to issue certificate %s", resources.DCName(d, inst)))
		return false, address, ctrl.Result{RequeueAfter: shortWait}, nil
	}

	// "provisioned" is a sticky per-DC fact: once a DC has provisioned or joined it stays
	// true, so a transient not-ready DC is not mistaken for a fresh join and a lost volume is data loss.
	// Keyed by DC NAME, not global index (Q-08): reordering or dropping a set must not carry it to another DC.
	provisioned := prevProvisioned(prev, resources.DCName(d, inst))
	bootstrap, order, seedDNS, joinSecret := false, "", "", ""
	if inst.Global == dc0 {
		bootstrap = d.Status.DomainSID == ""
		if d.Spec.JoinExisting != nil && bootstrap {
			// Migration: the provision root JOINS the existing forest as a writable DC (not a fresh provision).
			// Credentials come from the source join Secret; DNS is seeded at a source DC so it resolves the
			// forest. FSMO then converges onto the cnds DCs per spec.dcs (the migration).
			order, seedDNS, joinSecret = "join", d.Spec.JoinExisting.DCAddresses[0], d.Spec.JoinExisting.JoinSecretRef.Name
		}
	} else {
		bootstrap, order, seedDNS = !provisioned, "join", seed
	}

	pvc := &corev1.PersistentVolumeClaim{}
	err = r.Get(ctx, types.NamespacedName{Namespace: d.Namespace, Name: resources.DCName(d, inst)}, pvc)
	switch {
	case apierrors.IsNotFound(err):
		// Volume lost: DC 0 once the domain is provisioned (keyed on the stable domain SID, spec §5.6), or an
		// additional DC that had already joined. A brand-new DC legitimately has no volume yet.
		lost := (inst.Global == dc0 && d.Status.DomainSID != "") || (inst.Global > dc0 && provisioned)
		if lost {
			// Fatal only when it is the sole DC; a non-unique DC is reintegrated by rejoining a fresh volume.
			if len(prev) <= 1 {
				r.dataLoss(d, fmt.Sprintf("volume %s of the last DC is gone; restore the domain from a backup", resources.DCName(d, inst)))
				return false, address, ctrl.Result{}, nil
			}
			bootstrap, order, seedDNS = true, "join", seed
		}
		pvc = resources.PVC(d, inst)
		if resources.ReclaimPolicy(d, inst) == sambav1.ReclaimDelete {
			if err := controllerutil.SetControllerReference(d, pvc, r.Scheme); err != nil {
				return false, address, ctrl.Result{}, err
			}
		}
		if err := r.Create(ctx, pvc); err != nil {
			return false, address, ctrl.Result{}, fmt.Errorf("create PVC: %w", err)
		}
	case err != nil:
		return false, address, ctrl.Result{}, err
	case !pvc.DeletionTimestamp.IsZero():
		r.notReady(d, ReasonVolumeLost, fmt.Sprintf("volume %s is being deleted", pvc.Name))
		return false, address, ctrl.Result{RequeueAfter: wait}, nil
	}

	in := resources.PodInputs{
		Image: r.DefaultImage, AgentImage: r.AgentImage, ChronyImage: r.ChronyImage, ClusterDNS: r.ClusterDNS, SmbConf: smbConf,
		TLSRevision: revision, PKIAnchorsRevision: anchorsRev, PKINITEnabled: d.Spec.PKINIT != nil && d.Spec.PKINIT.Enabled, PKINITEKUChecking: domainEKUChecking(d), Bootstrap: bootstrap, Order: order, SeedDNS: seedDNS, SelfAddress: address, DirectoryResync: r.DirectoryResync, JoinSecret: joinSecret,
	}
	// Restore the first DC from a backup instead of provisioning (spec §6 J5). The archive comes from one of
	// three sources (exactly one is set, enforced by CEL): an in-cluster SambaDomainBackup, a PVC, or S3
	// directly (disaster recovery when the backup objects are gone but the S3 copy survives).
	if inst.Global == dc0 && bootstrap && d.Spec.Restore != nil {
		// spec.restore is INTERNAL — driven by SambaDomainRestore, not a public API. A direct spec.restore would
		// restore the DC data (which already holds the *result* of the domain's CRs) without re-applying those
		// CRs, leaving managed-looking AD objects with no managers and the operator-deployed services (file
		// servers, enrollment, federation…) gone. The orchestrated SambaDomainRestore stamps LabelRestore on the
		// domain it creates and re-applies the kit; refuse a spec.restore that does not carry the label, pointing
		// the user at the supported path.
		if d.Labels[resources.LabelRestore] == "" {
			r.notReady(d, ReasonInvalidConfiguration, "spec.restore is internal (restores data only, not the domain's CRs); use a SambaDomainRestore for a complete restore")
			return false, address, ctrl.Result{}, nil
		}
		rs := d.Spec.Restore
		switch {
		case rs.FromS3 != nil:
			in.RestoreS3 = &resources.S3RestoreInputs{
				Bucket: rs.FromS3.Bucket, Key: rs.FromS3.Key, Region: rs.FromS3.Region,
				Endpoint: rs.FromS3.Endpoint, CredentialsSecret: rs.FromS3.CredentialsSecretRef.Name,
			}
			in.RestoreFileName = path.Base(rs.FromS3.Key)
		case rs.FromPVC != nil:
			in.RestoreClaim, in.RestoreFileName = rs.FromPVC.ClaimName, rs.FromPVC.FileName
		case rs.BackupRef != nil:
			b := &sambav1.SambaDomainBackup{}
			if err := r.Get(ctx, types.NamespacedName{Namespace: d.Namespace, Name: rs.BackupRef.Name}, b); err != nil {
				r.notReady(d, ReasonInvalidConfiguration, fmt.Sprintf("restore backup %s: %v", rs.BackupRef.Name, err))
				return false, address, ctrl.Result{RequeueAfter: wait}, nil
			}
			if !meta.IsStatusConditionTrue(b.Status.Conditions, sambav1.BackupConditionCompleted) || b.Status.ClaimName == "" {
				r.notReady(d, ReasonProvisioning, fmt.Sprintf("waiting for backup %s to complete", b.Name))
				return false, address, ctrl.Result{RequeueAfter: wait}, nil
			}
			in.RestoreClaim, in.RestoreFileName = b.Status.ClaimName, b.Status.FileName
		default:
			r.notReady(d, ReasonInvalidConfiguration, "restore: set exactly one of backupRef, fromS3 or fromPVC")
			return false, address, ctrl.Result{RequeueAfter: wait}, nil
		}
	}
	pod, res, err := r.ensurePod(ctx, d, inst, in)
	if pod == nil || err != nil {
		return false, address, res, err
	}
	st, res, done := r.observeAgent(ctx, d, pod)
	if !done {
		return false, address, res, nil
	}
	// A joined DC carries the "replicated" readiness gate: drive it from the agent's replication health so
	// the pod leaves the round-robin domain Service while catching up and rejoins once converged.
	// Replication barrier: a joined DC (n>0) carries the "replicated" readiness gate and is not
	// announced ready until DRS replication has converged, so clients and FSMO operations do not land on a DC
	// still catching up. DC 0 is the provision root with no inbound partners, so it is never gated.
	//
	// Convergence is confirmed by EITHER side: the joiner's own `drs showrepl`, OR the seed (DC 0) seeing its
	// replication healthy. A freshly-joined DC on a Hardened (NTLM-off) domain cannot Kerberos-bind its OWN DRS
	// endpoint for many minutes (its showrepl returns LOGON_FAILURE), so relying on the joiner alone kept a
	// fully-replicated DC gated for 10+ min; the seed reports real convergence within a minute or two.
	if inst.Global > dc0 && st != nil {
		converged := st.ReplicationHealthy || r.peerConfirmsConvergence(ctx, d)
		if err := r.setReplicatedGate(ctx, pod, converged); err != nil {
			return false, address, ctrl.Result{}, err
		}
		if !converged {
			r.setCondition(d, sambav1.ConditionReady, metav1.ConditionFalse, ReasonReplicationConverging, fmt.Sprintf("DC %s: replication converging (%s)", pod.Name, st.ReplicationError))
			return false, address, ctrl.Result{RequeueAfter: wait}, nil
		}
	}
	if !podReady(pod) {
		r.setCondition(d, sambav1.ConditionReady, metav1.ConditionFalse, ReasonWaitingForPod, fmt.Sprintf("DC %s is not ready yet", pod.Name))
		return false, address, ctrl.Result{RequeueAfter: shortWait}, nil
	}
	// The DC is ready: report the FSMO roles its agent reads from the live directory, and mirror them onto
	// the pod labels so `kubectl get pod -l fsmo.cnds.dev/pdc` finds the holder (V6).
	if st != nil {
		*fsmoOut = st.FSMORoles
		*fsmoHoldersOut = st.FSMOHolders
		*domainFLOut = st.DomainFunctionalLevel
		*dnsHealthyOut, *dnsErrOut = st.DNSHealthy, st.DNSError
		*joinReadyOut, *joinPathOut = st.JoinInfraReady, st.JoinAccountPath // only meaningful on the PDC holder (S-08)
		*ntAuthOrphansOut = st.UnmanagedNTAuth                              // likewise PDC-holder-only (point-3)
		*gpoOrphansOut = st.UnmanagedGPOs                                   // likewise PDC-holder-only (gpo-ou-findings #3)
		*gpoDetailsOut = st.UnmanagedGPODetails                             // likewise PDC-holder-only (lossless adoption)
		*adminExpiryOut = st.AdminPasswordExpiry                            // likewise PDC-holder-only (R-06 sibling)
		if err := r.setFSMOLabels(ctx, pod, st.FSMORoles); err != nil {
			return false, address, ctrl.Result{}, err
		}
	}
	return true, address, ctrl.Result{}, nil
}

// maxDCs caps the total number of DCs across all sets.
const maxDCs = 7

// validateDCs checks spec.dcs: set names unique, total DC count within bounds, roles placeable, a role
// pinned at most once, and roles pinned only on a count-1 set (ambiguous otherwise). It returns "" when
// valid.
func validateDCs(d *sambav1.SambaDomain) string {
	names := map[string]bool{}
	total := 0
	pinned := map[string]string{} // role -> set that pins it
	for i := range d.Spec.DCs {
		s := &d.Spec.DCs[i]
		if names[s.Name] {
			return fmt.Sprintf("spec.dcs: duplicate set name %q", s.Name)
		}
		names[s.Name] = true
		count := max(int(s.Count), 1)
		total += count
		if len(s.Roles) > 0 && count != 1 {
			return fmt.Sprintf("spec.dcs[%s]: a set that pins roles must have count 1 (has %d)", s.Name, count)
		}
		for _, role := range s.Roles {
			if !dcplan.ValidRole(role) {
				return fmt.Sprintf("spec.dcs[%s]: unknown FSMO role %q", s.Name, role)
			}
			if other, ok := pinned[role]; ok {
				return fmt.Sprintf("spec.dcs: role %q pinned on both %q and %q", role, other, s.Name)
			}
			pinned[role] = s.Name
		}
	}
	if total > maxDCs {
		return fmt.Sprintf("spec.dcs: %d DCs requested, at most %d are supported", total, maxDCs)
	}
	return ""
}

// fsmoLabelPrefix namespaces the per-role presence labels the operator maintains on each DC pod.
const fsmoLabelPrefix = "fsmo.cnds.dev/"

// setFSMOLabels makes the pod carry exactly one fsmo.cnds.dev/<role>=true label per FSMO role it owns,
// adding the roles it gained and removing those it lost, so the labels always track live ownership.
func (r *SambaDomainReconciler) setFSMOLabels(ctx context.Context, pod *corev1.Pod, roles []string) error {
	want := make(map[string]bool, len(roles))
	for _, role := range roles {
		want[fsmoLabelPrefix+role] = true
	}
	patch := client.MergeFrom(pod.DeepCopy())
	changed := false
	for k := range pod.Labels {
		if strings.HasPrefix(k, fsmoLabelPrefix) && !want[k] {
			delete(pod.Labels, k)
			changed = true
		}
	}
	for k := range want {
		if pod.Labels == nil {
			pod.Labels = map[string]string{}
		}
		if pod.Labels[k] != "true" {
			pod.Labels[k] = "true"
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return r.Patch(ctx, pod, patch)
}

func (r *SambaDomainReconciler) reportWeakening(d *sambav1.SambaDomain, weak []samba.Weakening) {
	if len(weak) == 0 {
		r.setCondition(d, sambav1.ConditionSecurityProfileWeakened, metav1.ConditionFalse, ReasonNotWeakened, "")
		return
	}
	var names []string
	for _, w := range weak {
		names = append(names, w.String())
	}
	msg := "overrides weaken the Hardened profile: " + strings.Join(names, ", ")
	old := meta.FindStatusCondition(d.Status.Conditions, sambav1.ConditionSecurityProfileWeakened)
	if old == nil || old.Status != metav1.ConditionTrue || old.Message != msg {
		r.Recorder.Eventf(d, nil, corev1.EventTypeWarning, ReasonWeakened, ReasonWeakened, msg)
	}
	r.setCondition(d, sambav1.ConditionSecurityProfileWeakened, metav1.ConditionTrue, ReasonWeakened, msg)
}

func (r *SambaDomainReconciler) dataLoss(d *sambav1.SambaDomain, msg string) {
	if !meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionDataLoss) {
		r.Recorder.Eventf(d, nil, corev1.EventTypeWarning, ReasonVolumeLost, ReasonVolumeLost, msg)
	}
	r.setCondition(d, sambav1.ConditionDataLoss, metav1.ConditionTrue, ReasonVolumeLost, msg)
	r.notReady(d, ReasonVolumeLost, msg)
}

// ensureDirectoryAccess gives the DC its directory rights in Managed mode and removes them otherwise
// . Detaching takes effect when the DC pod restarts without an API token (hash change).
func (r *SambaDomainReconciler) ensureDirectoryAccess(ctx context.Context, d *sambav1.SambaDomain) error {
	sa := resources.DCServiceAccount(d)
	rb := resources.DCDirectoryRoleBinding(d)
	if !resources.Managed(d) {
		for _, o := range []client.Object{rb, sa} {
			if err := client.IgnoreNotFound(r.Delete(ctx, o)); err != nil {
				return fmt.Errorf("remove directory access: %w", err)
			}
		}
		return nil
	}
	for _, o := range []client.Object{sa, rb} {
		if err := controllerutil.SetControllerReference(d, o, r.Scheme); err != nil {
			return err
		}
		if err := r.Create(ctx, o); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("directory access: %w", err)
		}
	}
	return nil
}

// ensureAdminSecret generates the bootstrap Secret when the spec names none. The operator only creates it:
// it has no right to read it back. The DC agent reads it once, at provisioning.
func (r *SambaDomainReconciler) ensureAdminSecret(ctx context.Context, d *sambav1.SambaDomain) error {
	if d.Spec.AdminPasswordSecretRef != nil {
		return nil
	}
	pw, err := generatePassword(24)
	if err != nil {
		return err
	}
	s := &corev1.Secret{
		Name: resources.AdminSecretName(d), Namespace: d.Namespace, Labels: resources.DomainLabels(d),
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{resources.AdminPasswordKey: []byte(pw)},
	}
	// With Retain, the volume outlives the domain and stays usable only with this password.
	if resources.ReclaimPolicy(d, resources.PrimaryDC(d)) == sambav1.ReclaimDelete {
		if err := controllerutil.SetControllerReference(d, s, r.Scheme); err != nil {
			return err
		}
	}
	if err := r.Create(ctx, s); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	return nil
}

// ensureCertificate returns the revision of the issued certificate and whether it is ready. The revision,
// not the Secret content, tells when Samba must restart to load a renewed certificate.
func (r *SambaDomainReconciler) ensureCertificate(ctx context.Context, d *sambav1.SambaDomain, inst resources.DCInstance, address string) (string, bool, error) {
	want := resources.Certificate(d, inst, address)
	cur := &unstructured.Unstructured{}
	cur.SetGroupVersionKind(want.GroupVersionKind())
	cur.SetName(want.GetName())
	cur.SetNamespace(want.GetNamespace())
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, cur, func() error {
		cur.SetLabels(want.GetLabels())
		cur.Object["spec"] = want.Object["spec"]
		return controllerutil.SetControllerReference(d, cur, r.Scheme)
	})
	if err != nil {
		return "", false, fmt.Errorf("certificate: %w", err)
	}
	conds, _, _ := unstructured.NestedSlice(cur.Object, "status", "conditions")
	ready := false
	for _, c := range conds {
		if m, ok := c.(map[string]any); ok && m["type"] == "Ready" && m["status"] == "True" {
			ready = true
		}
	}
	rev, _, _ := unstructured.NestedInt64(cur.Object, "status", "revision")
	return fmt.Sprint(rev), ready && rev > 0, nil
}

// ensurePod creates the DC pod, or deletes it when its spec hash changed so that it is recreated with the
// same identity and volume. It returns the pod only when it exists and is not terminating.
func (r *SambaDomainReconciler) ensurePod(ctx context.Context, d *sambav1.SambaDomain, inst resources.DCInstance, in resources.PodInputs) (*corev1.Pod, ctrl.Result, error) {
	want := resources.Pod(d, inst, in)
	pod := &corev1.Pod{}
	err := r.Get(ctx, client.ObjectKeyFromObject(want), pod)
	if apierrors.IsNotFound(err) {
		if err := controllerutil.SetControllerReference(d, want, r.Scheme); err != nil {
			return nil, ctrl.Result{}, err
		}
		if err := r.Create(ctx, want); err != nil {
			return nil, ctrl.Result{}, fmt.Errorf("create pod: %w", err)
		}
		r.notReady(d, ReasonWaitingForPod, fmt.Sprintf("DC pod %s created", want.Name))
		return nil, ctrl.Result{RequeueAfter: shortWait}, nil
	}
	if err != nil {
		return nil, ctrl.Result{}, err
	}
	if !pod.DeletionTimestamp.IsZero() {
		r.notReady(d, ReasonWaitingForPod, fmt.Sprintf("DC pod %s is terminating", pod.Name))
		return nil, ctrl.Result{RequeueAfter: shortWait}, nil
	}
	restart := ""
	switch {
	case pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded:
		restart = fmt.Sprintf("DC pod %s is %s", pod.Name, pod.Status.Phase)
	case pod.Annotations[resources.AnnotationSpecHash] != want.Annotations[resources.AnnotationSpecHash]:
		restart = fmt.Sprintf("DC pod %s restarts to apply configuration, image or certificate changes", pod.Name)
	}
	if restart != "" {
		r.Recorder.Eventf(d, nil, corev1.EventTypeNormal, ReasonRestarting, ReasonRestarting, restart)
		if err := r.Delete(ctx, pod); client.IgnoreNotFound(err) != nil {
			return nil, ctrl.Result{}, err
		}
		r.notReady(d, ReasonRestarting, restart)
		return nil, ctrl.Result{RequeueAfter: shortWait}, nil
	}
	return pod, ctrl.Result{}, nil
}

// observeAgent reads the agent status of the DC pod and records provisioning. The agent provisions only
// when the pod carries the bootstrap order (set while status.domainSID is empty) and the volume is empty.
func (r *SambaDomainReconciler) observeAgent(ctx context.Context, d *sambav1.SambaDomain, pod *corev1.Pod) (*agent.Status, ctrl.Result, bool) {
	st, err := r.Agent.Status(ctx, pod)
	if err != nil {
		r.notReady(d, ReasonWaitingForPod, fmt.Sprintf("waiting for the agent of %s: %v", pod.Name, err))
		return nil, ctrl.Result{RequeueAfter: shortWait}, false
	}
	switch {
	case st.Provisioned && d.Status.DomainSID == "":
		d.Status.DomainSID = st.DomainSID
		if st.ProvisionedBy == "this-pod" {
			r.Recorder.Eventf(d, nil, corev1.EventTypeNormal, ReasonProvisioned, ReasonProvisioned, "domain %s provisioned with SID %s", d.Spec.Realm, st.DomainSID)
		} else {
			r.Recorder.Eventf(d, nil, corev1.EventTypeNormal, ReasonAdopted, ReasonAdopted, "volume %s already holds domain %s", pod.Name, st.DomainSID)
		}
	case st.Provisioned && st.DomainSID != d.Status.DomainSID:
		r.notReady(d, ReasonDomainMismatch, fmt.Sprintf("volume holds domain %s, status says %s", st.DomainSID, d.Status.DomainSID))
		return &st, ctrl.Result{}, false
	case st.Phase == agent.PhaseWaitingForBootstrap && d.Status.DomainSID != "":
		r.dataLoss(d, fmt.Sprintf("volume %s no longer holds domain %s; restore it from a backup", pod.Name, d.Status.DomainSID))
		return &st, ctrl.Result{}, false
	case st.Phase == agent.PhaseWaitingForBootstrap:
		// Empty volume, no SID yet, but a pod without the bootstrap order: recreate it with the order.
		r.notReady(d, ReasonProvisioning, fmt.Sprintf("recreating %s with the bootstrap order", pod.Name))
		_ = client.IgnoreNotFound(r.Delete(ctx, pod))
		return &st, ctrl.Result{RequeueAfter: shortWait}, false
	case st.Phase == agent.PhaseFailed && st.Reason == ReasonAdminSecretMissing:
		r.notReady(d, ReasonAdminSecretMissing, fmt.Sprintf("secret %s (key %s) is missing: %s", resources.AdminSecretName(d), resources.AdminSecretKey(d), st.Error))
		return &st, ctrl.Result{RequeueAfter: wait}, false
	case st.Phase == agent.PhaseFailed:
		r.notReady(d, ReasonLifecycleError, st.Error)
		return &st, ctrl.Result{RequeueAfter: wait}, false
	case !st.Provisioned:
		r.setCondition(d, sambav1.ConditionProvisioned, metav1.ConditionFalse, ReasonProvisioning, "the agent is provisioning the domain")
		r.notReady(d, ReasonProvisioning, fmt.Sprintf("agent of %s: %s", pod.Name, st.Phase))
		return &st, ctrl.Result{RequeueAfter: shortWait}, false
	}
	r.setCondition(d, sambav1.ConditionProvisioned, metav1.ConditionTrue, ReasonProvisioned, "domain "+d.Status.DomainSID)
	r.setCondition(d, sambav1.ConditionDataLoss, metav1.ConditionFalse, ReasonProvisioned, "")
	return &st, ctrl.Result{}, true
}

func (r *SambaDomainReconciler) finalize(ctx context.Context, d *sambav1.SambaDomain) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(d, resources.Finalizer) {
		return ctrl.Result{}, nil
	}
	del := func(obj client.Object) error { return client.IgnoreNotFound(r.Delete(ctx, obj)) }
	// Domain-wide objects, deleted once.
	objs := []client.Object{
		&corev1.Service{Name: d.Name, Namespace: d.Namespace},
	}
	// Per-DC objects, for every DC of every set.
	for _, inst := range resources.Instances(d) {
		objs = append(objs,
			&corev1.Pod{Name: resources.DCName(d, inst), Namespace: d.Namespace},
			&corev1.Service{Name: resources.DCName(d, inst), Namespace: d.Namespace},
			&corev1.ConfigMap{Name: resources.ConfigMapName(d, inst), Namespace: d.Namespace},
			// cert-manager does not own the Secrets it issues by default.
			&corev1.Secret{Name: resources.TLSSecretName(d, inst), Namespace: d.Namespace},
			resources.Certificate(d, inst, ""),
		)
		if resources.ReclaimPolicy(d, inst) == sambav1.ReclaimDelete {
			objs = append(objs, &corev1.PersistentVolumeClaim{Name: resources.DCName(d, inst), Namespace: d.Namespace})
		}
	}
	if resources.ReclaimPolicy(d, resources.PrimaryDC(d)) == sambav1.ReclaimDelete && d.Spec.AdminPasswordSecretRef == nil {
		objs = append(objs, &corev1.Secret{Name: resources.AdminSecretName(d), Namespace: d.Namespace})
	}
	for _, o := range objs {
		if err := del(o); err != nil && !meta.IsNoMatchError(err) {
			return ctrl.Result{}, fmt.Errorf("delete %T %s: %w", o, o.GetName(), err)
		}
	}
	controllerutil.RemoveFinalizer(d, resources.Finalizer)
	return ctrl.Result{}, r.Update(ctx, d)
}

func podReady(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// setReplicatedGate drives the ReplicatedCondition readiness gate on a joined DC pod from its replication
// health. It patches the pod status only when the value changes, so a healthy DC is written once (the gate
// is the mechanism that keeps a catching-up DC out of the round-robin domain Service).
func (r *SambaDomainReconciler) setReplicatedGate(ctx context.Context, pod *corev1.Pod, healthy bool) error {
	want := corev1.ConditionFalse
	if healthy {
		want = corev1.ConditionTrue
	}
	for i := range pod.Status.Conditions {
		if pod.Status.Conditions[i].Type == resources.ReplicatedCondition {
			if pod.Status.Conditions[i].Status == want {
				return nil
			}
			pod.Status.Conditions[i].Status = want
			pod.Status.Conditions[i].LastTransitionTime = metav1.Now()
			return r.Status().Update(ctx, pod)
		}
	}
	pod.Status.Conditions = append(pod.Status.Conditions, corev1.PodCondition{
		Type: resources.ReplicatedCondition, Status: want, Reason: "ReplicationHealth", LastTransitionTime: metav1.Now(),
	})
	return r.Status().Update(ctx, pod)
}

// peerConfirmsConvergence reports whether the provision root (DC 0 — the seed every joined DC replicates with)
// sees its own replication healthy. A freshly-joined DC on a Hardened (NTLM-off) domain cannot Kerberos-bind
// its OWN DRS endpoint for a while, so its `drs showrepl` returns LOGON_FAILURE and its self-reported
// ReplicationHealthy lags real convergence by many minutes. DC 0, whose Kerberos is long settled, replicates
// with the joiner and reports the truth: once DC 0 is [ALL GOOD] it has successfully replicated with every
// partner, including the joiner. Used only to corroborate the joiner's own (eventually-healthy) signal, so
// readiness is announced at real convergence rather than when the self-bind heals. Best-effort: error ⇒ false.
func (r *SambaDomainReconciler) peerConfirmsConvergence(ctx context.Context, d *sambav1.SambaDomain) bool {
	pod := &corev1.Pod{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: d.Namespace, Name: resources.DCName(d, resources.PrimaryDC(d))}, pod); err != nil {
		return false
	}
	st, err := r.Agent.Status(ctx, pod)
	if err != nil {
		return false
	}
	return st.ReplicationHealthy
}

// generatePassword returns a password meeting the AD complexity rules (upper, lower, digit, symbol).
func generatePassword(n int) (string, error) {
	classes := []string{"ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "-_.+=@%"}
	all := strings.Join(classes, "")
	pick := func(set string) (byte, error) {
		i, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[i.Int64()], nil
	}
	b := make([]byte, n)
	for i := range b {
		set := all
		if i < len(classes) {
			set = classes[i]
		}
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		b[i] = c
	}
	// Shuffle so the class-guaranteed characters are not always first.
	for i := len(b) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		b[i], b[j.Int64()] = b[j.Int64()], b[i]
	}
	return string(b), nil
}

// SetupWithManager sets up the controller with the Manager.
// pkiAnchorsRevision is a content fingerprint of the set of CA certificates published for the domain (the
// sorted union of every SambaTrustedCA's status thumbprints). Folded into the DC pod hash (S-10 D), it
// rolls the DCs — one at a time, via the PodDisruptionBudget and join-convergence gates — when the trusted
// set changes, so the KDC rebuilds its PKINIT anchors from NTAuth at the next boot. A stable set yields a
// stable hash (no churn); a transient list error is propagated so the pod is never rebuilt with a wrong hash.
func (r *SambaDomainReconciler) pkiAnchorsRevision(ctx context.Context, d *sambav1.SambaDomain) (string, error) {
	// The anchors matter only to the KDC (PKINIT). With PKINIT off there is nothing to reload, so a CA change
	// must not roll the DCs — Windows clients read NTAuth from the directory live, no restart needed.
	if d.Spec.PKINIT == nil || !d.Spec.PKINIT.Enabled {
		return "", nil
	}
	list := &sambav1.SambaTrustedCAList{}
	if err := r.List(ctx, list, client.InNamespace(d.Namespace)); err != nil {
		return "", err
	}
	seen := map[string]struct{}{}
	for i := range list.Items {
		ca := &list.Items[i]
		if ca.Spec.DomainRef.Name != d.Name {
			continue
		}
		if ca.Spec.NTAuth != nil && !*ca.Spec.NTAuth {
			continue
		}
		// Use status (what the agent has actually published), and do NOT skip a resource with a deletion
		// timestamp: its certificate is still in NTAuth until its finalizer (reconcileNTAuth) removes it, and
		// the finalizer removes it from NTAuth BEFORE the resource disappears. So the revision changes — and
		// the DC rolls — only once the certificate is really gone from the directory, never before. Rolling
		// on the deletion timestamp instead would boot the new DC while the certificate was still trusted.
		for _, t := range ca.Status.PublishedThumbprints {
			seen[t] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return "", nil
	}
	ts := make([]string, 0, len(seen))
	for t := range seen {
		ts = append(ts, t)
	}
	slices.Sort(ts)
	sum := sha256.Sum256([]byte(strings.Join(ts, ",")))
	return hex.EncodeToString(sum[:]), nil
}

// domainEKUChecking is the KDC pkinit_eku_checking value for the domain (empty => agent default "none").
func domainEKUChecking(d *sambav1.SambaDomain) string {
	if d.Spec.PKINIT == nil {
		return ""
	}
	return d.Spec.PKINIT.EKUChecking
}

// anchorsRollInProgress reports whether any DC pod is not yet on the applied anchors revision (a roll to it
// is under way or a pod is terminating). It reads the pod annotation only — never DC health — so an unrelated
// outage does not look like a roll in progress and does not block an urgent CA removal (S-10 D).
func (r *SambaDomainReconciler) anchorsRollInProgress(ctx context.Context, d *sambav1.SambaDomain, applied string) (bool, error) {
	sel := resources.DomainLabels(d)
	sel[resources.LabelRole] = "dc"
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(d.Namespace), client.MatchingLabels(sel)); err != nil {
		return false, err
	}
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.DeletionTimestamp != nil {
			return true, nil
		}
		if p.Annotations[resources.AnnotationPKIAnchorsRev] != applied {
			return true, nil
		}
	}
	return false, nil
}

func (r *SambaDomainReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaDomain{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&corev1.Pod{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&corev1.PersistentVolumeClaim{}).
		Owns(&policyv1.PodDisruptionBudget{}).
		// Roll the DCs when the domain's trusted-CA set changes (S-10 D): a SambaTrustedCA status change
		// enqueues its domain. The pod hash only moves if the set actually changed, so stable certs = no roll.
		Watches(&sambav1.SambaTrustedCA{}, handler.EnqueueRequestsFromMapFunc(func(_ context.Context, obj client.Object) []reconcile.Request {
			ca, ok := obj.(*sambav1.SambaTrustedCA)
			if !ok {
				return nil
			}
			return []reconcile.Request{{Namespace: ca.Namespace, Name: ca.Spec.DomainRef.Name}}
		})).
		Named("sambadomain").
		Complete(r)
}
