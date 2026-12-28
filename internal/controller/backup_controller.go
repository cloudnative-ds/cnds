package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/recorder"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/metrics"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

// SambaDomainBackupReconciler runs a one-shot backup Job and records its result.
type SambaDomainBackupReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder recorder.EventRecorder
	DCImage  string
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomainbackups,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomainbackups/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomainbackups/finalizers,verbs=update
// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=get;list;watch;create;delete

func (r *SambaDomainBackupReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	b := &sambav1.SambaDomainBackup{}
	if err := r.Get(ctx, req.NamespacedName, b); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !b.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	before := b.Status.DeepCopy()
	res, err := r.reconcile(ctx, b)
	b.Status.ObservedGeneration = b.Generation
	if !equality.Semantic.DeepEqual(before, &b.Status) {
		if uerr := r.Status().Update(ctx, b); uerr != nil {
			if apierrors.IsConflict(uerr) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, uerr
		}
	}
	return res, err
}

func (r *SambaDomainBackupReconciler) setCompleted(b *sambav1.SambaDomainBackup, s metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&b.Status.Conditions, metav1.Condition{
		Type: sambav1.BackupConditionCompleted, Status: s, Reason: reason, Message: msg, ObservedGeneration: b.Generation})
}

func (r *SambaDomainBackupReconciler) reconcile(ctx context.Context, b *sambav1.SambaDomainBackup) (ctrl.Result, error) {
	if meta.IsStatusConditionTrue(b.Status.Conditions, sambav1.BackupConditionCompleted) {
		return ctrl.Result{}, nil
	}
	d := &sambav1.SambaDomain{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: b.Namespace, Name: b.Spec.DomainRef.Name}, d); err != nil {
		if apierrors.IsNotFound(err) {
			r.setCompleted(b, metav1.ConditionFalse, "DomainNotFound", "SambaDomain "+b.Spec.DomainRef.Name+" not found")
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
		}
		return ctrl.Result{}, err
	}
	// Capturing Data runs samba-tool against a live DC, so it needs the domain Ready. A Manifests-only
	// backup just reads the CRs, so it only needs the domain to exist.
	if b.Includes(sambav1.BackupData) && (!meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionReady) || d.Status.DomainSID == "" || len(d.Status.DomainControllers) == 0) {
		r.setCompleted(b, metav1.ConditionFalse, "DomainNotReady", "waiting for the domain to be ready")
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}

	// Restore kit: gather the domain's manifests (and, when Data is also captured, a ready-to-apply restore
	// domain) into a ConfigMap the backup Job uploads/stages. Built once by the operator with its own client;
	// the Job handles the S3 credentials.
	if b.Includes(sambav1.BackupManifests) {
		manifestsYAML, restoreYAML, err := buildRestoreKit(ctx, r.Client, d, b)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("build restore kit: %w", err)
		}
		cm := resources.KitConfigMap(b, manifestsYAML, restoreYAML)
		if err := controllerutil.SetControllerReference(b, cm, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Create(ctx, cm); err != nil && !apierrors.IsAlreadyExists(err) {
			return ctrl.Result{}, fmt.Errorf("restore kit configmap: %w", err)
		}
	}

	// Archive volume (for Data, or to stage the kit when there is no S3 target).
	if resources.BackupJobNeedsPVC(b) && b.Spec.ExistingClaimName == "" {
		pvc := resources.BackupPVC(b)
		// Own the archive PVC only when its reclaimPolicy is Delete, so Retain (the default) keeps the archive
		// after the SambaDomainBackup is deleted — a restore can still read it via source.fromPVC, like a DC
		// volume. storage is immutable, so the policy cannot change under the PVC after creation.
		if b.Spec.Storage.ReclaimPolicy == sambav1.ReclaimDelete {
			if err := controllerutil.SetControllerReference(b, pvc, r.Scheme); err != nil {
				return ctrl.Result{}, err
			}
		}
		if err := r.Create(ctx, pvc); err != nil && !apierrors.IsAlreadyExists(err) {
			return ctrl.Result{}, fmt.Errorf("backup pvc: %w", err)
		}
	}

	// Backup Job.
	dcFQDN := resources.DCFQDN(d, resources.PrimaryDC(d))
	job := &batchv1.Job{}
	err := r.Get(ctx, types.NamespacedName{Namespace: b.Namespace, Name: resources.BackupJobName(b)}, job)
	if apierrors.IsNotFound(err) {
		// The backup clones the domain with samba-tool, so the Job must run the SAME image the domain's DCs run
		// (a version mismatch fails the LDAP bind with NT_STATUS_INVALID_PARAMETER). Use the domain's effective
		// image (spec.image when set, else the operator default), not the bare default.
		dcImage := d.Spec.Image
		if dcImage == "" {
			dcImage = r.DCImage
		}
		job = resources.BackupJob(b, d, dcImage, dcFQDN, d.Spec.Scheduling.Affinity, d.Status.DomainControllers[0].Address)
		if err := controllerutil.SetControllerReference(b, job, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Create(ctx, job); err != nil {
			return ctrl.Result{}, fmt.Errorf("backup job: %w", err)
		}
		r.setCompleted(b, metav1.ConditionFalse, sambav1.ReasonBackupRunning, "backup job started")
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	} else if err != nil {
		return ctrl.Result{}, err
	}
	switch {
	case job.Status.Succeeded > 0:
		if resources.BackupJobNeedsPVC(b) {
			b.Status.ClaimName = resources.BackupClaimName(b)
		}
		msg := "manifests captured"
		if b.Includes(sambav1.BackupData) {
			b.Status.FileName = resources.BackupFileName(b)
			b.Status.DomainSID = d.Status.DomainSID
			msg = "archive " + b.Status.FileName
		}
		// Fingerprint the restore kit the job staged, so the restore can refuse a hand-edited one (R-14).
		// Best-effort: if the kit is not visible yet it stays unverified rather than blocking completion.
		if kh := r.kitHash(ctx, b); kh != "" {
			b.Status.KitHash = kh
		}
		now := metav1.Now()
		b.Status.CompletionTime = &now
		metrics.RecordBackupSuccess(b.Namespace, b.Spec.DomainRef.Name, now.Time)
		r.setCompleted(b, metav1.ConditionTrue, sambav1.ReasonBackupCompleted, msg)
		r.Recorder.Eventf(b, nil, corev1.EventTypeNormal, sambav1.ReasonBackupCompleted, sambav1.ReasonBackupCompleted, "backup of %s completed", d.Name)
		return ctrl.Result{}, nil
	case job.Status.Failed >= 4:
		// Terminal failure: give the operator something to act on (Q-12) — a Warning event and a message
		// naming the job whose pod logs carry the real error — and drop the half-written archive PVC (it is
		// incomplete and would otherwise linger until the CR is deleted). The failed job is kept for its logs.
		msg := fmt.Sprintf("backup job %q failed after %d attempts; inspect its pod logs", job.Name, job.Status.Failed)
		r.setCompleted(b, metav1.ConditionFalse, sambav1.ReasonBackupFailed, msg)
		r.Recorder.Eventf(b, nil, corev1.EventTypeWarning, sambav1.ReasonBackupFailed, sambav1.ReasonBackupFailed, "backup of %s failed; see job %s logs", d.Name, job.Name)
		if resources.BackupJobNeedsPVC(b) {
			pvc := &corev1.PersistentVolumeClaim{Name: resources.BackupClaimName(b), Namespace: b.Namespace}
			_ = client.IgnoreNotFound(r.Delete(ctx, pvc, client.PropagationPolicy(metav1.DeletePropagationBackground)))
		}
		return ctrl.Result{}, nil
	default:
		r.setCompleted(b, metav1.ConditionFalse, sambav1.ReasonBackupRunning, "backup in progress")
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
}

// kitHash returns the SHA-256 of the restore kit's manifests document, or "" if the kit is not readable yet
// (best-effort — an unrecorded kit is simply left unverified at restore). ConfigMaps are not Secrets, so the
// operator may read them.
func (r *SambaDomainBackupReconciler) kitHash(ctx context.Context, b *sambav1.SambaDomainBackup) string {
	cm := &corev1.ConfigMap{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: b.Namespace, Name: resources.KitConfigMapName(b)}, cm); err != nil {
		return ""
	}
	m, ok := cm.Data[resources.KitManifestsFileName(b)]
	if !ok {
		return ""
	}
	sum := sha256.Sum256([]byte(m))
	return hex.EncodeToString(sum[:])
}

// SetupWithManager sets up the controller with the Manager.
func (r *SambaDomainBackupReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaDomainBackup{}).
		Owns(&batchv1.Job{}).
		Owns(&corev1.PersistentVolumeClaim{}).
		Named("sambadomainbackup").
		Complete(r)
}
