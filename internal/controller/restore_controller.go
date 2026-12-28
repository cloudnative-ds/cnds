package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/recorder"
	"sigs.k8s.io/yaml"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

// SambaDomainRestoreReconciler orchestrates a disaster-recovery restore. The state machine is
// backed entirely by the CR's status: each phase persists its progress to status.phase / status.steps, and
// a reconcile resumes from there — so a controller restart continues where it left off. The status is a
// hint, not the truth: a phase re-reads the live directory before acting (anti FSMO double-holding).
type SambaDomainRestoreReconciler struct {
	client.Client
	Recorder recorder.EventRecorder
	// KubeClient reads the fetch-kit Job's pod log (the restore kit manifests streamed from S3/PVC). The
	// controller-runtime client cannot read logs; this clientset can. Only used by phaseFetchKit.
	KubeClient kubernetes.Interface
}

// restorePhaseOrder is the ordered orchestration; status.steps mirrors it.
var restorePhaseOrder = []sambav1.RestorePhase{
	sambav1.RestorePhaseFetchKit,
	sambav1.RestorePhaseRestoreTemp,
	sambav1.RestorePhaseJoinFinal,
	sambav1.RestorePhaseReplicate,
	sambav1.RestorePhaseTransferFSMO,
	sambav1.RestorePhaseVerifyFinal,
	sambav1.RestorePhaseDemoteTemp,
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomainrestores,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomainrestores/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomainrestores/finalizers,verbs=update

// reapplyKitObjects recreates the kit's own custom resources by server-side apply (with ForceOwnership), which
// needs create and patch on each restorable kind — the gatekeeper's own marker is deliberately create-less, so
// the restore grants them here. kitGroupAllowed restricts the kit to the cnds.dev API group, so these verbs
// never reach beyond the operator's own resources. The set mirrors restoreKitKinds (minus SambaDomain, which
// phaseRestoreTemp creates through its own marker).
// +kubebuilder:rbac:groups=cnds.dev,resources=sambaorganizationalunits;sambausers;sambagroups;sambagrouppolicies;sambaserviceaccounts;sambatrustedcas;sambacertenrollments;sambagmsas;sambafileservers;sambaradiuses;sambafederations;sambadnsrecords,verbs=create;patch

func (r *SambaDomainRestoreReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	sdr := &sambav1.SambaDomainRestore{}
	if err := r.Get(ctx, req.NamespacedName, sdr); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// Terminal states: a completed restore for this requestID never re-runs (anti-replay); a failed one is
	// terminal too — retry = a fresh SambaDomainRestore (the spec is immutable).
	if sdr.Status.Phase == sambav1.RestorePhaseCompleted && sdr.Status.RequestID == sdr.Spec.RequestID {
		return ctrl.Result{}, nil
	}
	if sdr.Status.Phase == sambav1.RestorePhaseFailed {
		return ctrl.Result{}, nil
	}

	// Initialise the status-backed state machine on first sight.
	if sdr.Status.Phase == "" {
		sdr.Status.Phase = sambav1.RestorePhaseFetchKit
		sdr.Status.RequestID = sdr.Spec.RequestID
		sdr.Status.ObservedGeneration = sdr.Generation
		for _, p := range restorePhaseOrder {
			setStep(sdr, string(p), sambav1.StepPending, "")
		}
		meta.SetStatusCondition(&sdr.Status.Conditions, metav1.Condition{
			Type: sambav1.RestoreConditionProgressing, Status: metav1.ConditionTrue,
			Reason: "Started", Message: "orchestrated restore started"})
		return r.save(ctx, sdr, ctrl.Result{RequeueAfter: time.Second})
	}

	var (
		res ctrl.Result
		err error
	)
	switch sdr.Status.Phase {
	case sambav1.RestorePhaseFetchKit:
		res, err = r.phaseFetchKit(ctx, sdr)
	case sambav1.RestorePhaseRestoreTemp:
		res, err = r.phaseRestoreTemp(ctx, sdr)
	case sambav1.RestorePhaseJoinFinal:
		res, err = r.phaseJoinFinal(ctx, sdr)
	case sambav1.RestorePhaseReplicate:
		res, err = r.phaseReplicate(ctx, sdr)
	case sambav1.RestorePhaseTransferFSMO:
		res, err = r.phaseTransferFSMO(ctx, sdr)
	case sambav1.RestorePhaseVerifyFinal:
		res, err = r.phaseVerifyFinal(ctx, sdr)
	case sambav1.RestorePhaseDemoteTemp:
		res, err = r.phaseDemoteTemp(ctx, sdr)
	default:
		res = ctrl.Result{}
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	return r.save(ctx, sdr, res)
}

// kitConfigMapName is the in-cluster ConfigMap holding the restore kit's manifests. For backupRef the backup
// produced "<backup>-kit"; for fromS3/fromPVC phaseFetchKit materialises "<restore>-restore-kit".
func kitConfigMapName(sdr *sambav1.SambaDomainRestore) string {
	if sdr.Spec.Source.BackupRef != nil {
		return sdr.Spec.Source.BackupRef.Name + "-kit"
	}
	return sdr.Name + "-restore-kit"
}

// manifestsFromKit returns the kit's manifests document — the entry whose key ends in "-manifests.yaml" —
// source-agnostically (the key is "<name>-manifests.yaml" whatever produced the ConfigMap).
func manifestsFromKit(cm *corev1.ConfigMap) string {
	for k, v := range cm.Data {
		if strings.HasSuffix(k, "-manifests.yaml") {
			return v
		}
	}
	return ""
}

// sourceDesc is a short human description of a restore source, for status messages.
func sourceDesc(sdr *sambav1.SambaDomainRestore) string {
	switch {
	case sdr.Spec.Source.FromS3 != nil:
		return "S3 bucket " + sdr.Spec.Source.FromS3.Bucket
	case sdr.Spec.Source.FromPVC != nil:
		return "PVC " + sdr.Spec.Source.FromPVC.ClaimName
	default:
		return "backup"
	}
}

// +kubebuilder:rbac:groups=batch,resources=jobs,verbs=get;list;watch;create;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list
// +kubebuilder:rbac:groups="",resources=pods/log,verbs=get
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;update;patch

// phaseFetchKit makes the restore kit's manifests available in-cluster. For backupRef the backup already
// produced the kit ConfigMap, so this is a no-op. For fromS3/fromPVC it runs a Job that pulls the manifests
// (the S3 credentials / PVC stay inside that Job) and streams them to stdout; the controller
// reads the Job's log and writes the kit ConfigMap, never touching S3 or the PVC itself.
func (r *SambaDomainRestoreReconciler) phaseFetchKit(ctx context.Context, sdr *sambav1.SambaDomainRestore) (ctrl.Result, error) {
	if sdr.Spec.Source.BackupRef != nil {
		finishStep(sdr, string(sambav1.RestorePhaseFetchKit), "restore kit already in-cluster (backupRef)")
		sdr.Status.Phase = sambav1.RestorePhaseRestoreTemp
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	// Already materialised? (resume-safe)
	cm := &corev1.ConfigMap{}
	switch err := r.Get(ctx, types.NamespacedName{Namespace: sdr.Namespace, Name: kitConfigMapName(sdr)}, cm); {
	case err == nil:
		finishStep(sdr, string(sambav1.RestorePhaseFetchKit), "restore kit fetched into "+kitConfigMapName(sdr))
		sdr.Status.Phase = sambav1.RestorePhaseRestoreTemp
		return ctrl.Result{RequeueAfter: time.Second}, nil
	case !apierrors.IsNotFound(err):
		return ctrl.Result{}, err
	}
	// Ensure the fetch-kit Job.
	job, manifestsFile := r.fetchKitJob(sdr)
	cur := &batchv1.Job{}
	switch err := r.Get(ctx, types.NamespacedName{Namespace: sdr.Namespace, Name: job.Name}, cur); {
	case apierrors.IsNotFound(err):
		if err := r.Create(ctx, job); err != nil && !apierrors.IsAlreadyExists(err) {
			return ctrl.Result{}, fmt.Errorf("create fetch-kit job: %w", err)
		}
		setStep(sdr, string(sambav1.RestorePhaseFetchKit), sambav1.StepRunning, "fetching the restore kit from "+sourceDesc(sdr))
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	case err != nil:
		return ctrl.Result{}, err
	}
	if cur.Spec.BackoffLimit != nil && cur.Status.Failed > *cur.Spec.BackoffLimit {
		return r.failPhase(sdr, "fetch-kit job failed to pull the restore kit from "+sourceDesc(sdr))
	}
	if cur.Status.Succeeded == 0 {
		setStep(sdr, string(sambav1.RestorePhaseFetchKit), sambav1.StepRunning, "fetching the restore kit")
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	// Job done: read its pod log (= the manifests) and materialise the kit ConfigMap.
	content, err := r.readJobLog(ctx, sdr.Namespace, job.Name)
	if err != nil {
		setStep(sdr, string(sambav1.RestorePhaseFetchKit), sambav1.StepRunning, "reading the fetched kit")
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	if strings.TrimSpace(content) == "" {
		return r.failPhase(sdr, "fetched restore kit is empty (no manifests at the source)")
	}
	kit := &corev1.ConfigMap{
		Name: kitConfigMapName(sdr), Namespace: sdr.Namespace,
		Labels: map[string]string{resources.LabelManagedBy: resources.ManagedBy, resources.LabelRestore: sdr.Name},
		Data:   map[string]string{manifestsFile: content},
	}
	if err := r.Create(ctx, kit); err != nil && !apierrors.IsAlreadyExists(err) {
		return ctrl.Result{}, fmt.Errorf("materialise kit ConfigMap: %w", err)
	}
	finishStep(sdr, string(sambav1.RestorePhaseFetchKit), "restore kit fetched into "+kitConfigMapName(sdr))
	sdr.Status.Phase = sambav1.RestorePhaseRestoreTemp
	return ctrl.Result{RequeueAfter: time.Second}, nil
}

// fetchKitJob builds the Job that pulls the kit manifests for a fromS3/fromPVC restore, and returns the
// manifests file name to store the pulled content under in the kit ConfigMap.
func (r *SambaDomainRestoreReconciler) fetchKitJob(sdr *sambav1.SambaDomainRestore) (*batchv1.Job, string) {
	src := sdr.Spec.Source
	if src.FromS3 != nil {
		s3 := &resources.S3RestoreInputs{
			Bucket: src.FromS3.Bucket, Key: src.FromS3.Key, Region: src.FromS3.Region,
			Endpoint: src.FromS3.Endpoint, CredentialsSecret: src.FromS3.CredentialsSecretRef.Name,
		}
		manifestsKey := resources.KitManifestsFile(src.FromS3.Key)             // same prefix, "-manifests.yaml"
		manifestsFile := resources.KitManifestsFile(path.Base(src.FromS3.Key)) // ConfigMap key = basename
		return resources.FetchKitJob(sdr.Name, sdr.Namespace, s3, "", "", manifestsKey), manifestsFile
	}
	manifestsFile := resources.KitManifestsFile(src.FromPVC.FileName)
	return resources.FetchKitJob(sdr.Name, sdr.Namespace, nil, src.FromPVC.ClaimName, "", manifestsFile), manifestsFile
}

// readJobLog returns the combined log of the Job's (single, completed) pod — the manifests the fetch-kit
// container streamed to stdout. controller-runtime's client cannot read logs, so this uses the clientset.
func (r *SambaDomainRestoreReconciler) readJobLog(ctx context.Context, namespace, jobName string) (string, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(namespace),
		client.MatchingLabels{"batch.kubernetes.io/job-name": jobName}); err != nil {
		return "", err
	}
	if len(pods.Items) == 0 {
		return "", fmt.Errorf("no pod for job %s yet", jobName)
	}
	pod := pods.Items[0]
	for i := range pods.Items {
		if pods.Items[i].Status.Phase == corev1.PodSucceeded {
			pod = pods.Items[i]
			break
		}
	}
	raw, err := r.KubeClient.CoreV1().Pods(namespace).GetLogs(pod.Name, &corev1.PodLogOptions{}).DoRaw(ctx)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// phaseRestoreTemp restores the archive onto a throwaway DC set, which frees the original name. The kit
// ConfigMap (in-cluster for backupRef, materialised by phaseFetchKit for fromS3/fromPVC) gives the domain to
// recreate; the temp DC restores from spec.restore = the restore's own source.
func (r *SambaDomainRestoreReconciler) phaseRestoreTemp(ctx context.Context, sdr *sambav1.SambaDomainRestore) (ctrl.Result, error) {
	// Read the restore kit (the SambaDomain + its CRs). For backupRef the backup produced the kit ConfigMap
	// in-cluster; for fromS3/fromPVC the FetchKit phase materialised it. Either way, read it by the restore's
	// kit ConfigMap name and locate the manifests document by its "-manifests.yaml" suffix (source-agnostic).
	cm := &corev1.ConfigMap{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: sdr.Namespace, Name: kitConfigMapName(sdr)}, cm); err != nil {
		if apierrors.IsNotFound(err) {
			setStep(sdr, string(sambav1.RestorePhaseRestoreTemp), sambav1.StepRunning,
				"waiting for the restore kit ConfigMap "+kitConfigMapName(sdr))
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
		}
		return ctrl.Result{}, err
	}
	manifests := manifestsFromKit(cm)
	if manifests == "" {
		return r.failPhase(sdr, "restore kit has no manifests document (a Data-only backup cannot drive an orchestrated restore)")
	}
	kd, err := parseDomainFromKit(manifests)
	if err != nil {
		return r.failPhase(sdr, "restore kit: "+err.Error())
	}
	name := sdr.Spec.TargetDomain
	if name == "" {
		name = kd.Name
	}

	// Decide how the restored DC is named — the backup's own DC name is in the kit (not the spec), so CEL can't
	// check this; do it here, loudly and before any destructive act. restoreOriginalDCName reclaims the backup's
	// name via a temp-DC dance; restoredDCName restores fast under a new name; same-name-without-the-flag and
	// neither-set are refused.
	originalSet := dcSetName(kd)
	restoredSet, reclaim, errMsg := restorePlan(sdr, originalSet)
	if errMsg != "" {
		return r.failPhase(sdr, errMsg)
	}
	sdr.Status.FinalDCSet = restoredSet
	// Fast restore: the first (and only) DC is the permanent one, under its new name. Reclaim: restore onto a
	// throwaway temp DC first, then join the permanent DC under the original name (phaseJoinFinal).
	firstSet := restoredSet
	if reclaim {
		firstSet = tempSet(sdr)
	}

	// Create the target SambaDomain if absent: the kit's spec, restored onto firstSet. Not owner-ref'd —
	// the domain is the deliverable and outlives this restore record.
	d := &sambav1.SambaDomain{}
	switch err := r.Get(ctx, types.NamespacedName{Namespace: sdr.Namespace, Name: name}, d); {
	case apierrors.IsNotFound(err):
		nd := &sambav1.SambaDomain{
			Name: name, Namespace: sdr.Namespace,
			Labels: map[string]string{resources.LabelManagedBy: resources.ManagedBy, resources.LabelRestore: sdr.Name},
			Spec:   kd.Spec,
		}
		nd.Spec.DCs = []sambav1.DCSet{{Name: firstSet, Count: 1}}
		// The DC restores from the restore's own source (backupRef | fromS3 | fromPVC) via the low-level
		// SambaDomain.spec.restore mechanism; the LabelRestore stamped below authorises it (the internal-use gate).
		nd.Spec.Restore = sdr.Spec.Source.DeepCopy()
		if err := r.Create(ctx, nd); err != nil && !apierrors.IsAlreadyExists(err) {
			return ctrl.Result{}, fmt.Errorf("create target domain: %w", err)
		}
		setStep(sdr, string(sambav1.RestorePhaseRestoreTemp), sambav1.StepRunning,
			"restoring DC "+name+"-"+firstSet+"-0")
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	case err != nil:
		return ctrl.Result{}, err
	}

	// The found domain must be the one THIS restore created (it carries the restore label, set above). A
	// restore is not applied in place over a live domain — refuse to touch a domain that exists on its own,
	// so a stray targetDomain cannot disrupt production. Delete that domain (and its volumes) first to
	// restore over it.
	if d.Labels[resources.LabelRestore] != sdr.Name {
		msg := fmt.Sprintf("le domaine cible %q existe déjà et n'a pas été créé par cette restoration ; "+
			"une restoration ne s'applique pas sur un domaine vivant — supprimez-le (et ses volumes) d'abord", name)
		if r.Recorder != nil {
			r.Recorder.Eventf(sdr, nil, corev1.EventTypeWarning, "TargetDomainExists", "TargetDomainExists", msg)
		}
		return r.failPhase(sdr, msg)
	}

	if !meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionReady) {
		setStep(sdr, string(sambav1.RestorePhaseRestoreTemp), sambav1.StepRunning, "waiting for DC "+name+"-"+firstSet+"-0 to be ready")
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	if !reclaim {
		// Fast restore-to-new: the permanent DC is already up under its new name — no name to reclaim, no join.
		// Re-apply the kit's CRs and finish.
		finishStep(sdr, string(sambav1.RestorePhaseRestoreTemp), "DC restored under its new name "+name+"-"+firstSet+"-0")
		return r.finalizeRestore(ctx, d, sdr)
	}
	finishStep(sdr, string(sambav1.RestorePhaseRestoreTemp), "temp DC restored, original name freed")
	sdr.Status.Phase = sambav1.RestorePhaseJoinFinal
	return ctrl.Result{RequeueAfter: time.Second}, nil
}

// restorePlan decides the restored DC's set name from the spec and the backup's own DC set name. reclaim is
// true when the original name is reclaimed via the temp-DC dance; errMsg (non-empty) means refuse the restore.
func restorePlan(sdr *sambav1.SambaDomainRestore, originalSet string) (restoredSet string, reclaim bool, errMsg string) {
	wantOriginal := sdr.Spec.RestoreOriginalDCName != nil && *sdr.Spec.RestoreOriginalDCName
	newName := sdr.Spec.RestoredDCName
	switch {
	case wantOriginal:
		return originalSet, true, ""
	case newName == "":
		return "", false, "choose how to restore: set spec.restoredDCName to restore fast under a new DC name, " +
			"or spec.restoreOriginalDCName: true to reclaim the backup's original DC name " + originalSet + " via a temporary DC"
	case newName == originalSet:
		return "", false, fmt.Sprintf("spec.restoredDCName %q is the backup's own DC name; reclaiming it needs "+
			"spec.restoreOriginalDCName: true (a temporary-DC rename), or choose a different restoredDCName for a fast restore", newName)
	default:
		return newName, false, ""
	}
}

// dcSetName is the backup domain's DC set name (the first set, or the default when unspecified).
func dcSetName(kd *sambav1.SambaDomain) string {
	if len(kd.Spec.DCs) > 0 && kd.Spec.DCs[0].Name != "" {
		return kd.Spec.DCs[0].Name
	}
	return finalDCSet
}

// finalDCSet is the DEFAULT permanent DC set name, used when the backup recorded no custom one (dcSetName)
// or no resolved name is on the status yet (finalSet).
const finalDCSet = "dc"

// finalSet is the restored domain's permanent DC set name for this restore, resolved at RestoreTemp into
// status.finalDCSet (the backup's original name when reclaimed, or spec.restoredDCName for a fast restore).
func finalSet(sdr *sambav1.SambaDomainRestore) string {
	if sdr.Status.FinalDCSet != "" {
		return sdr.Status.FinalDCSet
	}
	return finalDCSet
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomains,verbs=get;list;watch;create;update;patch

// phaseJoinFinal adds the final DC set so a DC joins under the original name, next to the temporary one.
func (r *SambaDomainRestoreReconciler) phaseJoinFinal(ctx context.Context, sdr *sambav1.SambaDomainRestore) (ctrl.Result, error) {
	d, err := r.findTargetDomain(ctx, sdr)
	if err != nil {
		return ctrl.Result{}, err
	}
	if d == nil {
		return r.failPhase(sdr, "target domain not found")
	}
	hasFinal := false
	for _, set := range d.Spec.DCs {
		if set.Name == finalSet(sdr) {
			hasFinal = true
		}
	}
	if !hasFinal {
		d.Spec.DCs = append(d.Spec.DCs, sambav1.DCSet{Name: finalSet(sdr), Count: 1})
		if err := r.Update(ctx, d); err != nil {
			return ctrl.Result{}, fmt.Errorf("add final DC set: %w", err)
		}
		setStep(sdr, string(sambav1.RestorePhaseJoinFinal), sambav1.StepRunning,
			"joining final DC "+d.Name+"-"+finalSet(sdr)+"-0 under the original name")
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
	}
	finalPod := d.Name + "-" + finalSet(sdr) + "-0"
	for _, dc := range d.Status.DomainControllers {
		if dc.Name == finalPod && dc.Provisioned {
			finishStep(sdr, string(sambav1.RestorePhaseJoinFinal), "final DC joined under the original name")
			sdr.Status.Phase = sambav1.RestorePhaseReplicate
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
	}
	setStep(sdr, string(sambav1.RestorePhaseJoinFinal), sambav1.StepRunning, "waiting for the final DC to join")
	return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
}

// phaseReplicate waits for the joined DC to replicate and be reachable; SYSVOL propagates via SYSVOL
// replication. It re-reads the live domain status — the status is a hint, the directory the truth.
func (r *SambaDomainRestoreReconciler) phaseReplicate(ctx context.Context, sdr *sambav1.SambaDomainRestore) (ctrl.Result, error) {
	d, err := r.findTargetDomain(ctx, sdr)
	if err != nil {
		return ctrl.Result{}, err
	}
	if d == nil {
		return r.failPhase(sdr, "target domain not found")
	}
	finalPod := d.Name + "-" + finalSet(sdr) + "-0"
	finalReachable := false
	for _, dc := range d.Status.DomainControllers {
		if dc.Name == finalPod && dc.Reachable {
			finalReachable = true
		}
	}
	if finalReachable && meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionReady) {
		finishStep(sdr, string(sambav1.RestorePhaseReplicate), "final DC reachable, domain healthy across both DCs")
		sdr.Status.Phase = sambav1.RestorePhaseTransferFSMO
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	setStep(sdr, string(sambav1.RestorePhaseReplicate), sambav1.StepRunning, "waiting for replication / final DC reachable")
	return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
}

// findTargetDomain finds the SambaDomain this restore manages, by the label set when it was created.
func (r *SambaDomainRestoreReconciler) findTargetDomain(ctx context.Context, sdr *sambav1.SambaDomainRestore) (*sambav1.SambaDomain, error) {
	list := &sambav1.SambaDomainList{}
	if err := r.List(ctx, list, client.InNamespace(sdr.Namespace),
		client.MatchingLabels{resources.LabelRestore: sdr.Name}); err != nil {
		return nil, err
	}
	if len(list.Items) == 0 {
		return nil, nil
	}
	return &list.Items[0], nil
}

// allFSMORoles are pinned on the final DC. The FSMO reconciler transfers the five classic roles and seizes
// the two DNS roles (domaindns/forestdns can't be transferred to a DC that joined a restored domain — see
// internal/agent/directoryctl/fsmo.go), so the final DC ends up holding all seven.
var allFSMORoles = []string{"schema", "naming", "pdc", "rid", "infrastructure", "domaindns", "forestdns"}

// phaseTransferFSMO pins all FSMO roles on the final DC; the operator moves them off the temporary one.
// Done when the final DC holds them all in the live directory view (status FSMORoles come from `fsmo show`).
func (r *SambaDomainRestoreReconciler) phaseTransferFSMO(ctx context.Context, sdr *sambav1.SambaDomainRestore) (ctrl.Result, error) {
	d, err := r.findTargetDomain(ctx, sdr)
	if err != nil {
		return ctrl.Result{}, err
	}
	if d == nil {
		return r.failPhase(sdr, "target domain not found")
	}
	pinned := false
	for i := range d.Spec.DCs {
		if d.Spec.DCs[i].Name == finalSet(sdr) && !containsAll(d.Spec.DCs[i].Roles, allFSMORoles) {
			d.Spec.DCs[i].Roles = append([]string(nil), allFSMORoles...)
			pinned = true
		}
	}
	if pinned {
		if err := r.Update(ctx, d); err != nil {
			return ctrl.Result{}, fmt.Errorf("pin FSMO roles: %w", err)
		}
		setStep(sdr, string(sambav1.RestorePhaseTransferFSMO), sambav1.StepRunning, "transferring FSMO roles to the final DC")
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
	}
	finalPod := d.Name + "-" + finalSet(sdr) + "-0"
	for _, dc := range d.Status.DomainControllers {
		if dc.Name == finalPod && containsAll(dc.FSMORoles, allFSMORoles) {
			finishStep(sdr, string(sambav1.RestorePhaseTransferFSMO), "all FSMO roles on the final DC")
			sdr.Status.Phase = sambav1.RestorePhaseVerifyFinal
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
	}
	setStep(sdr, string(sambav1.RestorePhaseTransferFSMO), sambav1.StepRunning, "waiting for FSMO transfer")
	return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
}

// phaseVerifyFinal confirms the final DC is reachable and holds all FSMO roles.
func (r *SambaDomainRestoreReconciler) phaseVerifyFinal(ctx context.Context, sdr *sambav1.SambaDomainRestore) (ctrl.Result, error) {
	d, err := r.findTargetDomain(ctx, sdr)
	if err != nil {
		return ctrl.Result{}, err
	}
	if d == nil {
		return r.failPhase(sdr, "target domain not found")
	}
	finalPod := d.Name + "-" + finalSet(sdr) + "-0"
	for _, dc := range d.Status.DomainControllers {
		if dc.Name == finalPod && dc.Reachable && containsAll(dc.FSMORoles, allFSMORoles) {
			finishStep(sdr, string(sambav1.RestorePhaseVerifyFinal), "final DC reachable and holds all FSMO roles")
			sdr.Status.Phase = sambav1.RestorePhaseDemoteTemp
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
	}
	setStep(sdr, string(sambav1.RestorePhaseVerifyFinal), sambav1.StepRunning, "verifying the final DC")
	return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
}

// phaseDemoteTemp removes the temporary DC set (the operator demotes it gracefully — roles already moved),
// then re-applies the domain's other objects from the restore kit, and completes.
func (r *SambaDomainRestoreReconciler) phaseDemoteTemp(ctx context.Context, sdr *sambav1.SambaDomainRestore) (ctrl.Result, error) {
	d, err := r.findTargetDomain(ctx, sdr)
	if err != nil {
		return ctrl.Result{}, err
	}
	if d == nil {
		return r.failPhase(sdr, "target domain not found")
	}
	tmp := tempSet(sdr)
	tempPod := d.Name + "-" + tmp + "-0"
	hasTemp := false
	var kept []sambav1.DCSet
	for _, set := range d.Spec.DCs {
		if set.Name == tmp {
			hasTemp = true
		} else {
			kept = append(kept, set)
		}
	}
	if hasTemp {
		d.Spec.DCs = kept
		if err := r.Update(ctx, d); err != nil {
			return ctrl.Result{}, fmt.Errorf("remove temp set: %w", err)
		}
		setStep(sdr, string(sambav1.RestorePhaseDemoteTemp), sambav1.StepRunning, "demoting temporary DC "+tempPod)
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
	}
	for _, dc := range d.Status.DomainControllers {
		if dc.Name == tempPod {
			setStep(sdr, string(sambav1.RestorePhaseDemoteTemp), sambav1.StepRunning, "waiting for the temporary DC to be demoted")
			return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
		}
	}
	finishStep(sdr, string(sambav1.RestorePhaseDemoteTemp), "temporary DC demoted; only the original-name DC remains")
	return r.finalizeRestore(ctx, d, sdr)
}

// finalizeRestore re-applies the kit's CRs (when restoreObjects is on) and marks the restore Completed. Shared
// by the fast restore-to-new path (straight after the DC is up under its new name) and the orchestrated dance
// (after the temporary DC is demoted).
func (r *SambaDomainRestoreReconciler) finalizeRestore(ctx context.Context, d *sambav1.SambaDomain, sdr *sambav1.SambaDomainRestore) (ctrl.Result, error) {
	if restoreObjects(sdr) {
		n, err := r.reapplyKitObjects(ctx, sdr)
		if err != nil {
			return r.failPhase(sdr, "re-apply objects: "+err.Error())
		}
		r.Recorder.Eventf(sdr, nil, corev1.EventTypeNormal, "ObjectsRestored", "ObjectsRestored", "re-applied %d objects from the restore kit", n)
	}
	sdr.Status.Phase = sambav1.RestorePhaseCompleted
	meta.SetStatusCondition(&sdr.Status.Conditions, metav1.Condition{
		Type: sambav1.RestoreConditionProgressing, Status: metav1.ConditionFalse, Reason: "Completed", Message: "restore completed"})
	meta.SetStatusCondition(&sdr.Status.Conditions, metav1.Condition{
		Type: sambav1.RestoreConditionCompleted, Status: metav1.ConditionTrue, Reason: "Completed",
		Message: fmt.Sprintf("domain restored on DC %s-%s-0", d.Name, finalSet(sdr))})
	return ctrl.Result{}, nil
}

// reapplyKitObjects re-applies the domain's CRs (everything in the kit except the SambaDomain) by
// server-side apply, so users, groups, GPOs, file servers… come back too.
func (r *SambaDomainRestoreReconciler) reapplyKitObjects(ctx context.Context, sdr *sambav1.SambaDomainRestore) (int, error) {
	cm := &corev1.ConfigMap{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: sdr.Namespace, Name: kitConfigMapName(sdr)}, cm); err != nil {
		if apierrors.IsNotFound(err) {
			return 0, nil
		}
		return 0, err
	}
	manifests := manifestsFromKit(cm)
	if manifests == "" {
		return 0, nil
	}
	// R-14: for an in-cluster backup (backupRef) refuse a kit whose manifests no longer match the hash the
	// backup recorded at completion — a hand-edited kit ConfigMap must not smuggle extra directory objects (a
	// SambaUser, SambaGroup…) into the restore. A fromS3/fromPVC restore has no in-cluster SambaDomainBackup to
	// record a hash against, so its kit is applied unverified (same as a backup with no recorded hash).
	if sdr.Spec.Source.BackupRef != nil {
		backupName := sdr.Spec.Source.BackupRef.Name
		bk := &sambav1.SambaDomainBackup{}
		if err := r.Get(ctx, types.NamespacedName{Namespace: sdr.Namespace, Name: backupName}, bk); err == nil && bk.Status.KitHash != "" {
			sum := sha256.Sum256([]byte(manifests))
			if hex.EncodeToString(sum[:]) != bk.Status.KitHash {
				return 0, fmt.Errorf("restore kit %q does not match the hash recorded by backup %q; refusing a tampered kit (R-14)", kitConfigMapName(sdr), backupName)
			}
		}
	}
	n := 0
	for doc := range strings.SplitSeq(manifests, "\n---\n") {
		doc = strings.TrimSpace(doc)
		if doc == "" {
			continue
		}
		u := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(doc), u); err != nil {
			return n, err
		}
		if u.GetKind() == "" || u.GetKind() == "SambaDomain" {
			continue
		}
		// S-06: a restore kit is attacker-reachable (a ConfigMap). The operator applies its documents with
		// ForceOwnership, so it must only ever recreate its OWN custom resources — never a Secret, RBAC
		// object or workload smuggled into the kit. Whitelist by API group (every restorable CR shares it,
		// every dangerous core/apps/rbac resource is outside it); a foreign group means a tampered kit, so
		// fail loudly rather than skip.
		if !kitGroupAllowed(u) {
			return n, fmt.Errorf("restore kit contains a non-cnds resource %s (apiVersion %q); refusing to apply a tampered kit", u.GetKind(), u.GetAPIVersion())
		}
		u.SetNamespace(sdr.Namespace)
		// On restore the directory objects already live in the restored data, so a re-applied CR must ADOPT its
		// object rather than stall on "already exists and is not managed". The adopt annotation is honoured only
		// by the directory-object reconcilers (users, groups, OUs, GPOs…); workload kinds ignore it, so stamping
		// it on every kit document is safe.
		anns := u.GetAnnotations()
		if anns == nil {
			anns = map[string]string{}
		}
		anns[sambav1.AnnotationAdopt] = "true"
		u.SetAnnotations(anns)
		if err := r.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner("cnds-restore"), client.ForceOwnership); err != nil {
			return n, fmt.Errorf("apply %s/%s: %w", u.GetKind(), u.GetName(), err)
		}
		n++
	}
	return n, nil
}

// kitGroupAllowed reports whether a restore-kit document belongs to the cnds API group — the only
// resources the operator may recreate from a kit (S-06). Everything the operator writes into a kit shares
// this group; a Secret, RBAC object or workload would not, and must never be applied from an attacker-
// reachable ConfigMap.
func kitGroupAllowed(u *unstructured.Unstructured) bool {
	return u.GroupVersionKind().Group == sambav1.GroupVersion.Group
}

func restoreObjects(sdr *sambav1.SambaDomainRestore) bool {
	return sdr.Spec.RestoreObjects == nil || *sdr.Spec.RestoreObjects
}

func containsAll(have, want []string) bool {
	set := map[string]bool{}
	for _, h := range have {
		set[h] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

// parseDomainFromKit extracts the SambaDomain from a restore kit's multi-document manifests.yaml.
func parseDomainFromKit(manifestsYAML string) (*sambav1.SambaDomain, error) {
	if manifestsYAML == "" {
		return nil, fmt.Errorf("empty manifests")
	}
	for doc := range strings.SplitSeq(manifestsYAML, "\n---\n") {
		doc = strings.TrimSpace(doc)
		if doc == "" {
			continue
		}
		var tm metav1.TypeMeta
		if err := yaml.Unmarshal([]byte(doc), &tm); err != nil || tm.Kind != "SambaDomain" {
			continue
		}
		d := &sambav1.SambaDomain{}
		if err := yaml.Unmarshal([]byte(doc), d); err != nil {
			return nil, fmt.Errorf("unmarshal SambaDomain: %w", err)
		}
		return d, nil
	}
	return nil, fmt.Errorf("no SambaDomain in restore kit manifests")
}

func tempSet(sdr *sambav1.SambaDomainRestore) string {
	if sdr.Spec.TempDCSet != "" {
		return sdr.Spec.TempDCSet
	}
	return "restoretmp"
}

// setStep upserts an ordered step, stamping start/finish as the state changes.
func setStep(sdr *sambav1.SambaDomainRestore, name string, state sambav1.RestoreStepState, msg string) {
	now := metav1.Now()
	for i := range sdr.Status.Steps {
		if sdr.Status.Steps[i].Name == name {
			s := &sdr.Status.Steps[i]
			if s.State != state {
				if state == sambav1.StepRunning && s.StartedAt == nil {
					s.StartedAt = &now
				}
				if state == sambav1.StepDone || state == sambav1.StepFailed {
					s.FinishedAt = &now
				}
			}
			s.State, s.Message = state, msg
			return
		}
	}
	step := sambav1.RestoreStep{Name: name, State: state, Message: msg}
	if state == sambav1.StepRunning {
		step.StartedAt = &now
	}
	sdr.Status.Steps = append(sdr.Status.Steps, step)
}

func finishStep(sdr *sambav1.SambaDomainRestore, name, msg string) {
	setStep(sdr, name, sambav1.StepDone, msg)
}

// failPhase marks the current step and the restore Failed (terminal).
func (r *SambaDomainRestoreReconciler) failPhase(sdr *sambav1.SambaDomainRestore, msg string) (ctrl.Result, error) {
	setStep(sdr, string(sdr.Status.Phase), sambav1.StepFailed, msg)
	sdr.Status.Phase = sambav1.RestorePhaseFailed
	meta.SetStatusCondition(&sdr.Status.Conditions, metav1.Condition{
		Type: sambav1.RestoreConditionProgressing, Status: metav1.ConditionFalse, Reason: "Failed", Message: msg})
	meta.SetStatusCondition(&sdr.Status.Conditions, metav1.Condition{
		Type: sambav1.RestoreConditionFailed, Status: metav1.ConditionTrue, Reason: "Failed", Message: msg})
	return ctrl.Result{}, nil
}

// save persists the status subresource and returns the requeue result.
func (r *SambaDomainRestoreReconciler) save(ctx context.Context, sdr *sambav1.SambaDomainRestore, res ctrl.Result) (ctrl.Result, error) {
	if err := r.Status().Update(ctx, sdr); err != nil {
		return statusResult(err) // Q-13: a conflict is a clean requeue, not a logged error
	}
	return res, nil
}

func (r *SambaDomainRestoreReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaDomainRestore{}).Named("sambadomainrestore").Complete(r)
}
