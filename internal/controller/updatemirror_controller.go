package controller

import (
	"context"
	"fmt"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

// UpdateMirrorReconciler provisions the internet-zone half of the airgap pipeline: an ObjectBucketClaim
// (optional) plus a CronJob running update-mirror that pulls a selection from Microsoft into the S3 transit
// bucket an UpdateServer (possibly in another cluster) serves.
type UpdateMirrorReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	Image  string // update-mirror image
}

// +kubebuilder:rbac:groups=cnds.dev,resources=updatemirrors,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=updatemirrors/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=updatemirrors/finalizers,verbs=update

func (r *UpdateMirrorReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	um := &sambav1.UpdateMirror{}
	if err := r.Get(ctx, req.NamespacedName, um); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !um.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	before := um.Status.DeepCopy()

	// S3 destination: provision the transit bucket (unless an existing claim is referenced). OCI writes straight
	// to the registry — no bucket at all.
	os := um.Spec.Storage.ObjectStorage
	if os != nil && os.ExistingClaim == "" {
		want := resources.UMBucketClaim(um)
		cur := &unstructured.Unstructured{}
		cur.SetGroupVersionKind(want.GroupVersionKind())
		cur.SetName(want.GetName())
		cur.SetNamespace(want.GetNamespace())
		if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cur, func() error {
			cur.SetLabels(want.GetLabels())
			cur.Object["spec"] = want.Object["spec"]
			return controllerutil.SetControllerReference(um, cur, r.Scheme)
		}); err != nil {
			return ctrl.Result{}, fmt.Errorf("objectbucketclaim: %w", err)
		}
	}

	// Mirror CronJob.
	cj := &batchv1.CronJob{Name: resources.UMName(um), Namespace: um.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cj, func() error {
		want := resources.UMCronJob(um, r.Image)
		cj.Labels = want.Labels
		cj.Spec = want.Spec
		return controllerutil.SetControllerReference(um, cj, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("mirror cronjob: %w", err)
	}

	// Status: the operator owns everything EXCEPT LastRun — destination, bucket, last successful sync (from the
	// CronJob), phase, conditions. It deliberately does NOT read the destination registry/S3: the run summary in
	// status.lastRun is written by the mirror Job itself (it has both the numbers and the creds), so the operator
	// needs no destination credentials and keeps no secrets:get. It never sets LastRun, so its Status().Update
	// preserves whatever the Job last wrote (resourceVersion guards concurrent writes).
	um.Status.ObservedGeneration = um.Generation
	if os != nil {
		um.Status.Bucket = resources.UMBucketClaimName(um)
	}
	um.Status.Destination = destinationString(um)
	if cj.Status.LastSuccessfulTime != nil {
		um.Status.LastSync = cj.Status.LastSuccessfulTime
	}
	if um.Status.LastSync != nil {
		um.Status.Phase = "Ready"
		setUMCondition(um, "Ready", metav1.ConditionTrue, "Synced", "last sync "+um.Status.LastSync.Format(time.RFC3339))
	} else {
		um.Status.Phase = "Syncing"
		setUMCondition(um, "Ready", metav1.ConditionFalse, "Pending", "mirror CronJob scheduled, awaiting first successful run")
	}
	// Progressing: a mirror run is in flight when the CronJob reports active Job(s). Surfaced as its own
	// condition (and Phase=Syncing) so `kubectl get`/the console show "a sync is running now" rather than only
	// the last completed run — a full first sync is long (catalog cold-walk + tens of GB of content).
	runActive := len(cj.Status.Active) > 0
	if runActive {
		um.Status.Phase = "Syncing"
		setUMCondition(um, "Progressing", metav1.ConditionTrue, "Importing",
			fmt.Sprintf("mirror run in progress (%d active job(s)); live phase/counts in the Job logs", len(cj.Status.Active)))
	} else {
		setUMCondition(um, "Progressing", metav1.ConditionFalse, "Idle", "no mirror run in progress")
	}
	if !equality.Semantic.DeepEqual(before, &um.Status) {
		if err := r.Status().Update(ctx, um); err != nil {
			return statusResult(err)
		}
	}
	// Requeue sooner while a run is active (so Progressing clears promptly); otherwise just keep LastSync fresh.
	requeue := 5 * time.Minute
	if runActive {
		requeue = 30 * time.Second
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// destinationString summarises where the mirror writes, for status/UI.
func destinationString(um *sambav1.UpdateMirror) string {
	switch {
	case um.Spec.Storage.OCI != nil:
		return "oci:" + um.Spec.Storage.OCI.Repository
	case um.Spec.Storage.ObjectStorage != nil:
		return "s3:" + resources.UMBucketClaimName(um)
	default:
		return ""
	}
}

func setUMCondition(um *sambav1.UpdateMirror, t string, s metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&um.Status.Conditions, metav1.Condition{
		Type: t, Status: s, Reason: reason, Message: msg, ObservedGeneration: um.Generation,
	})
}

func (r *UpdateMirrorReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.UpdateMirror{}).
		Owns(&batchv1.CronJob{}).
		Complete(r)
}
