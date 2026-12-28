package controller

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/metrics"
	"github.com/cloudnative-ds/cnds/internal/resources"
	ustore "github.com/cloudnative-ds/cnds/internal/updates/store"
)

// UpdateServerReconciler deploys update-server (the CNDS update server) for an UpdateServer and drives its offer from
// the UpdateApprovals that reference it. Child objects (PVC, Service, Deployment) are owner-referenced and
// garbage-collected on delete.
type UpdateServerReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	Image  string // update-server image
}

// +kubebuilder:rbac:groups=cnds.dev,resources=updateservers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=updateservers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=updateservers/finalizers,verbs=update
// +kubebuilder:rbac:groups=cnds.dev,resources=updateapprovals,verbs=get;list;watch
// +kubebuilder:rbac:groups=cnds.dev,resources=updateapprovals/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=services;persistentvolumeclaims;configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups=batch,resources=cronjobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=objectbucket.io,resources=objectbucketclaims,verbs=get;list;watch;create;update;patch;delete

func (r *UpdateServerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	us := &sambav1.UpdateServer{}
	if err := r.Get(ctx, req.NamespacedName, us); err != nil {
		if apierrors.IsNotFound(err) {
			metrics.ForgetComponent("updateserver", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !us.DeletionTimestamp.IsZero() {
		metrics.ForgetComponent("updateserver", us.Namespace, us.Name)
		return ctrl.Result{}, nil // children are owner-referenced and garbage-collected
	}
	defer func() { metrics.RecordComponent("updateserver", us.Namespace, us.Name, us.Status.Conditions) }()
	before := us.Status.DeepCopy()
	res, err := r.reconcile(ctx, us)
	us.Status.ObservedGeneration = us.Generation
	if !equality.Semantic.DeepEqual(before, &us.Status) {
		if uerr := r.Status().Update(ctx, us); uerr != nil {
			return statusResult(uerr)
		}
	}
	return res, err
}

func (r *UpdateServerReconciler) reconcile(ctx context.Context, us *sambav1.UpdateServer) (ctrl.Result, error) {
	// A store backend is required: OCI (a registry path) or ObjectStorage (an S3 transit bucket). There is no
	// PVC backend (an in-cluster server reads S3 or OCI; a local filesystem store is CLI-only).
	if us.Spec.Storage.OCI == nil && us.Spec.Storage.ObjectStorage == nil {
		setUSCondition(us, sambav1.UpdateServerConditionReady, metav1.ConditionFalse, "NoStorage", "spec.storage must set oci or objectStorage")
		// No backend = no catalog: don't leave a stale Synced=True from a previous valid config (the PVC backend
		// was removed, so a server still on it lands here and must not look synced).
		setUSCondition(us, sambav1.UpdateServerConditionSynced, metav1.ConditionFalse, "NoStorage", "no store backend: nothing to load")
		us.Status.Phase = "Degraded"
		return ctrl.Result{}, nil
	}

	// S3 mode: provision the ObjectBucketClaim (unless the spec references an existing one). The OBC's Secret +
	// ConfigMap (same name) are wired into the server and Syncer as env.
	if os := us.Spec.Storage.ObjectStorage; os != nil && os.ExistingClaim == "" {
		want := resources.USBucketClaim(us)
		cur := &unstructured.Unstructured{}
		cur.SetGroupVersionKind(want.GroupVersionKind())
		cur.SetName(want.GetName())
		cur.SetNamespace(want.GetNamespace())
		if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cur, func() error {
			cur.SetLabels(want.GetLabels())
			cur.Object["spec"] = want.Object["spec"]
			return controllerutil.SetControllerReference(us, cur, r.Scheme)
		}); err != nil {
			return ctrl.Result{}, fmt.Errorf("objectbucketclaim: %w", err)
		}
	}

	// Client-facing Service.
	svc := &corev1.Service{Name: resources.USName(us), Namespace: us.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
		want := resources.USService(us)
		svc.Labels = want.Labels
		svc.Annotations = want.Annotations
		svc.Spec.Type = want.Spec.Type
		svc.Spec.Selector = want.Spec.Selector
		svc.Spec.Ports = want.Spec.Ports
		return controllerutil.SetControllerReference(us, svc, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("service: %w", err)
	}

	// Resolve the client-facing address (LoadBalancer ingress, else ClusterIP) → status.endpoint / update-server --self.
	addr := usServiceAddress(svc)
	endpoint := resources.USEndpoint(us, addr)
	us.Status.Endpoint = endpoint

	// Approval policy from every UpdateApproval pointing at this server, grouped by client target group →
	// approvals.json ConfigMap mounted in update-server (strict client-side targeting).
	approvals, err := r.buildApprovals(ctx, us)
	if err != nil {
		return ctrl.Result{}, err
	}
	wantCM := resources.USApprovalsConfigMap(us, approvals)
	// Hash the rendered approvals so a policy change rolls the server pod: update-server reads approvals.json
	// ONLY at startup, and a mounted-ConfigMap update neither restarts it nor propagates instantly — so an
	// approval change would otherwise not take effect until a manual restart (the gap that forced the
	// leaf-guids workaround to step a far-behind client). The pod-template annotation makes the operator roll
	// the Deployment whenever the policy changes, and the fresh pod mounts the already-updated ConfigMap.
	approvalsHash := fmt.Sprintf("%x", sha256.Sum256([]byte(wantCM.Data[ustore.ApprovalsFile])))
	cm := &corev1.ConfigMap{Name: resources.USApprovalsName(us), Namespace: us.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		cm.Labels = wantCM.Labels
		cm.Data = wantCM.Data
		return controllerutil.SetControllerReference(us, cm, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("approvals configmap: %w", err)
	}

	// update-server Deployment.
	dep := &appsv1.Deployment{Name: resources.USName(us), Namespace: us.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, dep, func() error {
		want := resources.USDeployment(us, r.Image, endpoint)
		dep.Labels = want.Labels
		dep.Spec = want.Spec
		dep.Spec.Replicas = hibReplicas(us.Spec.Hibernation, dep.Spec.Replicas)
		if dep.Spec.Template.Annotations == nil {
			dep.Spec.Template.Annotations = map[string]string{}
		}
		dep.Spec.Template.Annotations["cnds.dev/approvals-hash"] = approvalsHash
		return controllerutil.SetControllerReference(us, dep, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("deployment: %w", err)
	}
	setHibernated(&us.Status.Conditions, us.Spec.Hibernation, us.Generation)
	if us.Spec.Hibernation { // scaled to zero; skip status scraping while parked
		meta.SetStatusCondition(&us.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "Hibernated", Message: "spec.hibernation is set: update server scaled to zero", ObservedGeneration: us.Generation})
		return ctrl.Result{}, nil
	}

	// (The upstream mirror is a separate UpdateMirror resource now — airgap: it runs in the internet zone,
	// this server in the isolated zone, sharing only the S3 transit bucket.)

	// Status: phase + Ready condition from the Deployment's availability. OfferedUpdates comes from the
	// server's /_status once it is up (the operator holds no metadata; the real offer is per target group).
	ready := dep.Status.ReadyReplicas >= 1
	us.Status.OfferedUpdates = 0
	catalogEntries := -1 // -1 = /_status not scraped yet
	catalogErrMsg := ""  // non-empty = _catalog present but unreadable/unsupported (server degraded)
	if ready {
		// Scrape the server's /_status (the operator holds no metadata) for the detailed offer + client counter.
		if rep := r.scrapeStatus(ctx, us); rep != nil {
			catalogEntries = rep.CatalogEntries
			catalogErrMsg = rep.CatalogError
			offered := make([]sambav1.OfferedUpdateStatus, 0, len(rep.Offered))
			for _, o := range rep.Offered {
				offered = append(offered, sambav1.OfferedUpdateStatus{GUID: o.GUID, KB: o.KB, Title: o.Title})
			}
			us.Status.Offered = offered
			us.Status.OfferedUpdates = int32(len(offered))
			us.Status.UnresolvedKBs = rep.UnresolvedKBs
			us.Status.ClientsContacted = int32(rep.ClientsContacted)
			if rep.LastContact != "" {
				if t, err := time.Parse(time.RFC3339, rep.LastContact); err == nil {
					us.Status.LastClientContact = &metav1.Time{Time: t}
				}
			}
			// Record the reported signature state regardless.
			if s := rep.Signature; s != nil {
				st := &sambav1.UpdateSignatureStatus{Mode: s.Mode, Verified: s.Verified, Digest: s.Digest, Error: s.Error}
				if t, err := time.Parse(time.RFC3339, s.CheckedAt); err == nil {
					st.CheckedAt = &metav1.Time{Time: t}
				}
				us.Status.Signature = st
			} else {
				us.Status.Signature = nil
			}
			// SignatureVerified is only meaningful when a verify key is configured. Without verifyKeyRef the server
			// cannot verify a signature (and a plainHTTP registry has none to check), so NEVER assert the condition
			// — and clear any stale one left by a previous config — rather than claim "verified against the key".
			switch hasVerifyKey := us.Spec.Serve.VerifyKeyRef != nil && us.Spec.Serve.VerifyKeyRef.Name != ""; {
			case !hasVerifyKey:
				meta.RemoveStatusCondition(&us.Status.Conditions, sambav1.UpdateServerConditionSignatureVerified)
			case rep.Signature != nil && rep.Signature.Verified:
				setUSCondition(us, sambav1.UpdateServerConditionSignatureVerified, metav1.ConditionTrue, "Verified", "catalog signature verified against the configured key")
			default:
				msg := "catalog signature missing or invalid"
				if rep.Signature != nil && rep.Signature.Error != "" {
					msg += ": " + rep.Signature.Error
				}
				setUSCondition(us, sambav1.UpdateServerConditionSignatureVerified, metav1.ConditionFalse, "VerificationFailed", msg)
			}
			// Lineage: the channel of the store actually being served (read from the catalog). Compare it to the
			// server's own update-channel label — a mismatch means it is serving a store from a different channel
			// than declared (mis-wired replication). Only assert the condition when a label is set.
			us.Status.Channel = rep.Channel
			us.Status.CatalogDigest = rep.CatalogDigest // freshness: compare to the feeding mirror's catalogDigest
			if want := us.Labels[resources.UpdateChannelLabel]; want != "" {
				if rep.Channel == want {
					setUSCondition(us, sambav1.UpdateServerConditionChannelVerified, metav1.ConditionTrue, "Match",
						"served store's channel matches the update-channel label ("+want+")")
				} else {
					setUSCondition(us, sambav1.UpdateServerConditionChannelVerified, metav1.ConditionFalse, "Mismatch",
						"served store channel "+quoteOrNone(rep.Channel)+" != update-channel label "+quoteOrNone(want)+" (mis-wired replication?)")
				}
			}
		}
	}
	switch {
	case addr == "":
		setUSCondition(us, sambav1.UpdateServerConditionReady, metav1.ConditionFalse, "AwaitingAddress", "waiting for the Service to get an address")
		us.Status.Phase = "Provisioning"
	case ready:
		setUSCondition(us, sambav1.UpdateServerConditionReady, metav1.ConditionTrue, "Serving", fmt.Sprintf("update-server serving at %s", endpoint))
		us.Status.Phase = "Ready"
	default:
		setUSCondition(us, sambav1.UpdateServerConditionReady, metav1.ConditionFalse, "Starting", "update-server pod is starting")
		us.Status.Phase = "Provisioning"
	}
	// CatalogReadable: the _catalog is present but unreadable, or a newer format than this server understands
	// (mirror/server version drift). The server then serves 0 updates (degraded) instead of a misleading
	// partial manifest-walk — surface it loudly as Degraded so a broken server never looks Ready.
	if catalogErrMsg != "" {
		setUSCondition(us, "CatalogReadable", metav1.ConditionFalse, "Unreadable", catalogErrMsg)
		us.Status.Phase = "Degraded"
	} else if catalogEntries >= 0 {
		setUSCondition(us, "CatalogReadable", metav1.ConditionTrue, "OK", "catalog loaded and understood")
	}
	// Synced reflects the destination-read state: the server loads its catalog from the destination an UpdateMirror
	// writes. True once a catalog is loaded (N entries); Unknown while the catalog count is not yet known. (The
	// server loads once at startup; a mirror re-sync is picked up on the next pod restart.)
	switch {
	case !ready || addr == "":
		setUSCondition(us, sambav1.UpdateServerConditionSynced, metav1.ConditionUnknown, "Starting", "catalog not loaded yet")
	case catalogEntries >= 0:
		setUSCondition(us, sambav1.UpdateServerConditionSynced, metav1.ConditionTrue, "CatalogLoaded", fmt.Sprintf("catalog loaded from the destination: %d entries", catalogEntries))
	default:
		setUSCondition(us, sambav1.UpdateServerConditionSynced, metav1.ConditionUnknown, "NoStatus", "server up but /_status not yet scraped")
	}

	if !ready || addr == "" {
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	return ctrl.Result{}, nil
}

// buildApprovals aggregates every UpdateApproval pointing at this server into the per-target-group approval
// policy update-server enforces. A target with AllClients (or an approval with no target) maps to the "*" group (all
// groups); a TargetGroup maps to that group. KB numbers are normalized (no "KB" prefix) and resolved to GUIDs
// by update-server against the store (the operator holds no metadata).
func (r *UpdateServerReconciler) buildApprovals(ctx context.Context, us *sambav1.UpdateServer) (*ustore.Approvals, error) {
	list := &sambav1.UpdateApprovalList{}
	if err := r.List(ctx, list, client.InNamespace(us.Namespace)); err != nil {
		return nil, err
	}
	ap := &ustore.Approvals{Version: 1, Groups: map[string]ustore.GroupApproval{}}
	add := func(group, kb, guid string) {
		g := ap.Groups[group]
		if kb != "" {
			g.KBs = append(g.KBs, kb)
		}
		if guid != "" {
			g.GUIDs = append(g.GUIDs, guid)
		}
		ap.Groups[group] = g
	}
	for i := range list.Items {
		a := &list.Items[i]
		if a.Spec.ServerRef.Name != us.Name || !a.DeletionTimestamp.IsZero() {
			continue
		}
		var groups []string
		for _, t := range a.Spec.Targets {
			if t.AllClients {
				groups = append(groups, ustore.ApprovalAllGroups)
			}
			if t.TargetGroup != "" {
				groups = append(groups, t.TargetGroup)
			}
		}
		if len(groups) == 0 {
			groups = []string{ustore.ApprovalAllGroups} // no target => every group
		}
		for _, u := range a.Spec.Updates {
			kb := ""
			if u.KB != "" {
				kb = strings.TrimPrefix(strings.TrimPrefix(u.KB, "KB"), "kb")
			}
			for _, g := range groups {
				add(g, kb, strings.ToLower(u.GUID))
			}
		}
		// Rule-based approval: hand the classification names to the server, which expands them to their member
		// updates against its catalog (the operator holds no update metadata). Applies on top of the explicit list.
		if a.Spec.AutoApprove != nil {
			for _, c := range a.Spec.AutoApprove.Classifications {
				if c = strings.TrimSpace(c); c == "" {
					continue
				}
				for _, g := range groups {
					ga := ap.Groups[g]
					ga.Classifications = append(ga.Classifications, c)
					ap.Groups[g] = ga
				}
			}
		}
	}
	return ap, nil
}

// updateStatusReport mirrors the server's /_status JSON (internal/updates.StatusReport) for parsing without
// importing the server package into the controller.
type updateStatusReport struct {
	Offered []struct {
		GUID  string `json:"guid"`
		KB    string `json:"kb"`
		Title string `json:"title"`
	} `json:"offered"`
	UnresolvedKBs    []string `json:"unresolvedKBs"`
	ClientsContacted int      `json:"clientsContacted"`
	LastContact      string   `json:"lastContact"`
	CatalogEntries   int      `json:"catalogEntries"`
	Channel          string   `json:"channel"`
	CatalogDigest    string   `json:"catalogDigest"`
	CatalogError     string   `json:"catalogError"`
	Signature        *struct {
		Mode      string `json:"mode"`
		Verified  bool   `json:"verified"`
		Digest    string `json:"digest"`
		CheckedAt string `json:"checkedAt"`
		Error     string `json:"error"`
	} `json:"signature"`
}

var scrapeClient = &http.Client{Timeout: 5 * time.Second}

// scrapeStatus fetches /_status from a running server pod (the operator holds no metadata itself). Returns nil
// if no pod is reachable — the status then keeps its previous values rather than erroring.
func (r *UpdateServerReconciler) scrapeStatus(ctx context.Context, us *sambav1.UpdateServer) *updateStatusReport {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(us.Namespace), client.MatchingLabels(resources.USSelectorLabels(us))); err != nil {
		return nil
	}
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.Status.Phase != corev1.PodRunning || p.Status.PodIP == "" {
			continue
		}
		url := fmt.Sprintf("http://%s/_status", net.JoinHostPort(p.Status.PodIP, fmt.Sprintf("%d", resources.USMetricsPort())))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			continue
		}
		resp, err := scrapeClient.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		var rep updateStatusReport
		if json.Unmarshal(body, &rep) == nil {
			return &rep
		}
	}
	return nil
}

func (r *UpdateServerReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// Re-reconcile the server when an approval that references it changes.
	mapApproval := func(ctx context.Context, obj client.Object) []reconcile.Request {
		ap, ok := obj.(*sambav1.UpdateApproval)
		if !ok || ap.Spec.ServerRef.Name == "" {
			return nil
		}
		return []reconcile.Request{{Namespace: ap.Namespace, Name: ap.Spec.ServerRef.Name}}
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.UpdateServer{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.PersistentVolumeClaim{}).
		Owns(&corev1.ConfigMap{}).
		Watches(&sambav1.UpdateApproval{}, handler.EnqueueRequestsFromMapFunc(mapApproval)).
		Complete(r)
}

// usServiceAddress returns the external LoadBalancer address (IP or hostname). For a non-LoadBalancer Service
// it falls back to the ClusterIP; for a LoadBalancer it returns "" until the ingress address is assigned (so
// the self URL always points at the stable external address clients can reach).
func usServiceAddress(svc *corev1.Service) string {
	for _, ing := range svc.Status.LoadBalancer.Ingress {
		if ing.IP != "" {
			return ing.IP
		}
		if ing.Hostname != "" {
			return ing.Hostname
		}
	}
	if svc.Spec.Type != corev1.ServiceTypeLoadBalancer && svc.Spec.ClusterIP != "" && svc.Spec.ClusterIP != corev1.ClusterIPNone {
		return svc.Spec.ClusterIP
	}
	return ""
}

func setUSCondition(us *sambav1.UpdateServer, condType string, status metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&us.Status.Conditions, metav1.Condition{
		Type: condType, Status: status, Reason: reason, Message: msg, ObservedGeneration: us.Generation,
	})
}

// quoteOrNone renders a channel value for a condition message ("(none)" when empty).
func quoteOrNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return `"` + s + `"`
}

// UpdateApprovalReconciler validates an UpdateApproval and reflects what it approved in its status. The actual
// offer is driven by the UpdateServerReconciler (which watches approvals); this one only validates + reports.
type UpdateApprovalReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=cnds.dev,resources=updateapprovals,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=updateapprovals/status,verbs=get;update;patch

func (r *UpdateApprovalReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ap := &sambav1.UpdateApproval{}
	if err := r.Get(ctx, req.NamespacedName, ap); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !ap.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	before := ap.Status.DeepCopy()

	us := &sambav1.UpdateServer{}
	err := r.Get(ctx, types.NamespacedName{Namespace: ap.Namespace, Name: ap.Spec.ServerRef.Name}, us)
	cond := metav1.Condition{Type: sambav1.UpdateApprovalConditionApproved, ObservedGeneration: ap.Generation}
	switch {
	case apierrors.IsNotFound(err):
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "ServerNotFound", fmt.Sprintf("UpdateServer %q not found", ap.Spec.ServerRef.Name)
	case err != nil:
		return ctrl.Result{}, err
	default:
		unresolved := map[string]bool{}
		for _, kb := range us.Status.UnresolvedKBs {
			unresolved[kb] = true
		}
		var approved, rejected []string
		for _, u := range ap.Spec.Updates {
			switch {
			case u.KB != "":
				kb := strings.TrimPrefix(strings.TrimPrefix(u.KB, "KB"), "kb")
				if unresolved[kb] {
					rejected = append(rejected, "KB"+kb)
				} else {
					approved = append(approved, "KB"+kb)
				}
			case u.GUID != "":
				approved = append(approved, u.GUID)
			}
		}
		ap.Status.Approved = approved
		ap.Status.Rejected = rejected
		switch {
		case len(rejected) > 0:
			cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "SomeRejected", fmt.Sprintf("%d approved, %d absent from the mirror (%s)", len(approved), len(rejected), strings.Join(rejected, ","))
		default:
			cond.Status, cond.Reason, cond.Message = metav1.ConditionTrue, "Approved", fmt.Sprintf("%d update(s) handed to %q", len(approved), us.Name)
		}
	}
	meta.SetStatusCondition(&ap.Status.Conditions, cond)
	ap.Status.ObservedGeneration = ap.Generation
	if !equality.Semantic.DeepEqual(before, &ap.Status) {
		if uerr := r.Status().Update(ctx, ap); uerr != nil {
			return statusResult(uerr)
		}
	}
	return ctrl.Result{}, nil
}

func (r *UpdateApprovalReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// Re-reconcile approvals when their referenced server changes (its status.unresolvedKBs drives rejected).
	mapServer := func(ctx context.Context, obj client.Object) []reconcile.Request {
		us, ok := obj.(*sambav1.UpdateServer)
		if !ok {
			return nil
		}
		list := &sambav1.UpdateApprovalList{}
		if err := r.List(ctx, list, client.InNamespace(us.Namespace)); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for i := range list.Items {
			if list.Items[i].Spec.ServerRef.Name == us.Name {
				reqs = append(reqs, reconcile.Request{Namespace: list.Items[i].Namespace, Name: list.Items[i].Name})
			}
		}
		return reqs
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.UpdateApproval{}).
		Watches(&sambav1.UpdateServer{}, handler.EnqueueRequestsFromMapFunc(mapServer)).
		Complete(r)
}
