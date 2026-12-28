package controller

import (
	"context"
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
	"github.com/cloudnative-ds/cnds/internal/resources"
)

// SambaCertRevocationReconciler revokes a certificate by running a one-shot Job (ces-server --revoke) that
// calls the OpenBao mount of the referenced SambaCertEnrollment. The operator never talks to OpenBao itself:
// the revoke-scoped token is mounted into the Job by the kubelet. Revocation is terminal —
// once Ready is True the reconciler does nothing further.
type SambaCertRevocationReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder recorder.EventRecorder
	Image    string // operator image, which ships /ces-server
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambacertrevocations,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambacertrevocations/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambacertrevocations/finalizers,verbs=update

func (r *SambaCertRevocationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	cr := &sambav1.SambaCertRevocation{}
	if err := r.Get(ctx, req.NamespacedName, cr); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !cr.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	before := cr.Status.DeepCopy()
	res, err := r.reconcile(ctx, cr)
	cr.Status.ObservedGeneration = cr.Generation
	if !equality.Semantic.DeepEqual(before, &cr.Status) {
		if uerr := r.Status().Update(ctx, cr); uerr != nil {
			if apierrors.IsConflict(uerr) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, uerr
		}
	}
	return res, err
}

func (r *SambaCertRevocationReconciler) setReady(cr *sambav1.SambaCertRevocation, s metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&cr.Status.Conditions, metav1.Condition{
		Type: sambav1.ConditionReady, Status: s, Reason: reason, Message: msg, ObservedGeneration: cr.Generation})
}

func (r *SambaCertRevocationReconciler) reconcile(ctx context.Context, cr *sambav1.SambaCertRevocation) (ctrl.Result, error) {
	// Terminal: the certificate is already revoked. Nothing more to do (revocation is permanent).
	if meta.IsStatusConditionTrue(cr.Status.Conditions, sambav1.ConditionReady) {
		return ctrl.Result{}, nil
	}

	// The enrollment supplies the OpenBao address/mount and the revoke-scoped token.
	ce := &sambav1.SambaCertEnrollment{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: cr.Namespace, Name: cr.Spec.EnrollmentRef.Name}, ce); err != nil {
		if apierrors.IsNotFound(err) {
			r.setReady(cr, metav1.ConditionFalse, "EnrollmentNotFound", "SambaCertEnrollment "+cr.Spec.EnrollmentRef.Name+" not found")
			return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
		}
		return ctrl.Result{}, err
	}
	if ce.Spec.OpenBao.RevokeTokenSecretRef == nil {
		r.setReady(cr, metav1.ConditionFalse, "RevokeTokenMissing",
			"enrollment "+ce.Name+" has no openbao.revokeTokenSecretRef (a token with update on <mount>/revoke is required to revoke)")
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}

	// One-shot revoke Job, owner-referenced so it is GC'd with the CR (TTL cleans it up anyway).
	job := &batchv1.Job{}
	err := r.Get(ctx, types.NamespacedName{Namespace: cr.Namespace, Name: resources.RevokeJobName(cr)}, job)
	if apierrors.IsNotFound(err) {
		job = resources.RevokeJob(cr, ce, r.Image)
		if err := controllerutil.SetControllerReference(cr, job, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Create(ctx, job); err != nil {
			return ctrl.Result{}, err
		}
		r.setReady(cr, metav1.ConditionFalse, "RevokeRunning", "revoke job started")
		return ctrl.Result{RequeueAfter: 3 * time.Second}, nil
	} else if err != nil {
		return ctrl.Result{}, err
	}

	switch {
	case jobConditionTrue(job, batchv1.JobComplete):
		t := metav1.Now()
		if job.Status.CompletionTime != nil {
			t = *job.Status.CompletionTime
		}
		cr.Status.RevocationTime = t.UTC().Format(time.RFC3339)
		r.setReady(cr, metav1.ConditionTrue, "Revoked", "certificate "+cr.Spec.SerialNumber+" revoked")
		r.Recorder.Eventf(cr, nil, corev1.EventTypeNormal, "Revoked", "Revoked", "revoked certificate %s on enrollment %s", cr.Spec.SerialNumber, ce.Name)
		return ctrl.Result{}, nil
	case jobConditionTrue(job, batchv1.JobFailed):
		msg := "revoke job " + job.Name + " failed; inspect its pod logs"
		r.setReady(cr, metav1.ConditionFalse, "RevokeFailed", msg)
		r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, "RevokeFailed", "RevokeFailed", "revoke of %s failed; see job %s logs", cr.Spec.SerialNumber, job.Name)
		return ctrl.Result{}, nil
	default:
		r.setReady(cr, metav1.ConditionFalse, "RevokeRunning", "revoke in progress")
		return ctrl.Result{RequeueAfter: 3 * time.Second}, nil
	}
}

// jobConditionTrue reports whether the Job carries condition t with status True.
func jobConditionTrue(job *batchv1.Job, t batchv1.JobConditionType) bool {
	for _, c := range job.Status.Conditions {
		if c.Type == t && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// SetupWithManager sets up the controller with the Manager.
func (r *SambaCertRevocationReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaCertRevocation{}).
		Owns(&batchv1.Job{}).
		Named("sambacertrevocation").
		Complete(r)
}
