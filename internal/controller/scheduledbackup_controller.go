package controller

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/robfig/cron/v3"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/recorder"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// SambaScheduledBackupReconciler stamps out SambaDomainBackup objects on a cron schedule and prunes old
// ones (the CloudNativePG ScheduledBackup pattern). It creates no Job itself; the SambaDomainBackup
// controller runs each backup.
type SambaScheduledBackupReconciler struct {
	client.Client
	// APIReader reads straight from the API server (uncached). Retention lists through it so it always sees
	// the backup just created this reconcile — the cached client lags its own writes, which would otherwise
	// keep maxBackups+1 for one tick.
	APIReader client.Reader
	Scheme    *runtime.Scheme
	Recorder  recorder.EventRecorder
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambascheduledbackups,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambascheduledbackups/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambascheduledbackups/finalizers,verbs=update

func (r *SambaScheduledBackupReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	sb := &sambav1.SambaScheduledBackup{}
	if err := r.Get(ctx, req.NamespacedName, sb); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !sb.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	before := sb.Status.DeepCopy()
	res, err := r.reconcile(ctx, sb)
	sb.Status.ObservedGeneration = sb.Generation
	if !equality.Semantic.DeepEqual(before, &sb.Status) {
		if uerr := r.Status().Update(ctx, sb); uerr != nil {
			if apierrors.IsConflict(uerr) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, uerr
		}
	}
	return res, err
}

func (r *SambaScheduledBackupReconciler) reconcile(ctx context.Context, sb *sambav1.SambaScheduledBackup) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	if sb.Spec.Suspend != nil && *sb.Spec.Suspend {
		sb.Status.NextScheduleTime = nil
		return ctrl.Result{}, nil
	}

	schedule, err := cron.ParseStandard(sb.Spec.Schedule)
	if err != nil {
		if r.Recorder != nil {
			r.Recorder.Eventf(sb, nil, "Warning", "InvalidSchedule", "InvalidSchedule", "cron invalide %q: %v", sb.Spec.Schedule, err)
		}
		sb.Status.NextScheduleTime = nil
		return ctrl.Result{}, nil // attend un changement de spec
	}

	now := time.Now()
	immediate := sb.Spec.Immediate != nil && *sb.Spec.Immediate

	var next time.Time
	due := false
	switch {
	case sb.Status.LastScheduleTime == nil && immediate:
		due = true
	case sb.Status.LastScheduleTime == nil:
		next = schedule.Next(sb.CreationTimestamp.Time)
		due = !now.Before(next)
	default:
		next = schedule.Next(sb.Status.LastScheduleTime.Time)
		due = !now.Before(next)
	}

	if due {
		name := fmt.Sprintf("%s-%s", sb.Name, now.UTC().Format("20060102-150405"))
		if err := r.createBackup(ctx, sb, name); err != nil {
			return ctrl.Result{}, err
		}
		if r.Recorder != nil {
			r.Recorder.Eventf(sb, nil, "Normal", "BackupCreated", "BackupCreated", "SambaDomainBackup %s créé", name)
		}
		t := metav1.NewTime(now)
		sb.Status.LastScheduleTime = &t
		sb.Status.LastBackupName = name
		if err := r.applyRetention(ctx, sb); err != nil {
			logger.Error(err, "échec de la rétention des sauvegardes")
		}
		next = schedule.Next(now)
	}

	nt := metav1.NewTime(next)
	sb.Status.NextScheduleTime = &nt

	d := max(time.Until(next), time.Second)
	return ctrl.Result{RequeueAfter: d}, nil
}

// createBackup stamps out a timestamped SambaDomainBackup owned by the schedule.
func (r *SambaScheduledBackupReconciler) createBackup(ctx context.Context, sb *sambav1.SambaScheduledBackup, name string) error {
	b := &sambav1.SambaDomainBackup{
		Name:      name,
		Namespace: sb.Namespace,
		Labels: map[string]string{
			"app.kubernetes.io/managed-by": "cnds",
			"cnds.dev/scheduled-backup":    sb.Name,
		},
		Spec: sambav1.SambaDomainBackupSpec{
			DomainRef:     sb.Spec.DomainRef,
			Storage:       sb.Spec.Template.Storage,
			StorageTarget: sb.Spec.Template.StorageTarget,
			Include:       sb.Spec.Template.Include,
		},
	}
	if err := controllerutil.SetControllerReference(sb, b, r.Scheme); err != nil {
		return err
	}
	if err := r.Create(ctx, b); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return nil // collision à la même seconde : on saute ce tick
		}
		return err
	}
	return nil
}

// applyRetention keeps only the MaxBackups most recent owned backups, deleting older ones.
func (r *SambaScheduledBackupReconciler) applyRetention(ctx context.Context, sb *sambav1.SambaScheduledBackup) error {
	if sb.Spec.Retention == nil || sb.Spec.Retention.MaxBackups <= 0 {
		return nil
	}
	// Uncached read so the backup just created this reconcile is counted (the cached client lags its writes).
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}
	var list sambav1.SambaDomainBackupList
	if err := reader.List(ctx, &list, client.InNamespace(sb.Namespace),
		client.MatchingLabels{"cnds.dev/scheduled-backup": sb.Name}); err != nil {
		return err
	}
	owned := make([]sambav1.SambaDomainBackup, 0, len(list.Items))
	for i := range list.Items {
		if metav1.IsControlledBy(&list.Items[i], sb) {
			owned = append(owned, list.Items[i])
		}
	}
	if len(owned) <= sb.Spec.Retention.MaxBackups {
		return nil
	}
	slices.SortFunc(owned, func(a, b sambav1.SambaDomainBackup) int {
		return b.CreationTimestamp.Compare(a.CreationTimestamp.Time)
	})
	for i := sb.Spec.Retention.MaxBackups; i < len(owned); i++ {
		victim := owned[i]
		if !victim.DeletionTimestamp.IsZero() {
			continue
		}
		if err := r.Delete(ctx, &victim); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *SambaScheduledBackupReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaScheduledBackup{}).
		Owns(&sambav1.SambaDomainBackup{}).
		Named("sambascheduledbackup").
		Complete(r)
}
