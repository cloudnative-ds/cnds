package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// Summary conditions on a SambaDomainRestore (the ordered progress lives in status.steps, not here).
	RestoreConditionProgressing = "Progressing"
	RestoreConditionCompleted   = "Completed"
	RestoreConditionFailed      = "Failed"
)

// RestorePhase is the current phase of an orchestrated restore. Ordered; the status also keeps a
// per-step history in status.steps.
type RestorePhase string

const (
	RestorePhasePending RestorePhase = "Pending"
	// RestorePhaseFetchKit materialises the backup's restore kit (manifests) into an in-cluster ConfigMap.
	// No-op for backupRef (the kit is already an in-cluster ConfigMap); for fromS3/fromPVC it runs a Job that
	// pulls the manifests (creds isolated in the pull container) and writes the ConfigMap, so
	// the operator never reads S3/PVC itself.
	RestorePhaseFetchKit     RestorePhase = "FetchKit"
	RestorePhaseRestoreTemp  RestorePhase = "RestoreTemp"
	RestorePhaseJoinFinal    RestorePhase = "JoinFinal"
	RestorePhaseReplicate    RestorePhase = "Replicate"
	RestorePhaseTransferFSMO RestorePhase = "TransferFSMO"
	RestorePhaseVerifyFinal  RestorePhase = "VerifyFinal"
	RestorePhaseDemoteTemp   RestorePhase = "DemoteTemp"
	RestorePhaseCompleted    RestorePhase = "Completed"
	RestorePhaseFailed       RestorePhase = "Failed"
)

// RestoreStepState is the state of one orchestration step.
// +kubebuilder:validation:Enum=Pending;Running;Done;Failed
type RestoreStepState string

const (
	StepPending RestoreStepState = "Pending"
	StepRunning RestoreStepState = "Running"
	StepDone    RestoreStepState = "Done"
	StepFailed  RestoreStepState = "Failed"
)

// SambaDomainRestoreSpec is the user's disaster-recovery request — the single entry point for restoring a
// domain, Velero-style but orchestrated. From `source` alone the operator finds both the DC data archive
// and the backup's restore kit (the SambaDomain and its CRs,), recreates the DC under its
// original name via a temporary DC, then re-applies the CRs — the whole domain comes back from this one
// object. The spec is frozen: every field is immutable (CEL self == oldSelf) so the record stays a faithful,
// self-sufficient basis for audit and for resuming after a crash. SambaDomain.spec.restore is no longer the
// user interface — it is the low-level mechanism this orchestration drives.
// +kubebuilder:validation:XValidation:rule="!(has(self.restoredDCName) && size(self.restoredDCName) > 0 && has(self.restoreOriginalDCName) && self.restoreOriginalDCName)",message="set at most one of restoredDCName (fast restore under a new DC name) or restoreOriginalDCName (reclaim the original DC name)"
type SambaDomainRestoreSpec struct {
	// Source is the backup to restore from — exactly one of backupRef / fromS3 / fromPVC (same shape as
	// SambaDomain.spec.restore). The operator reads the DC data archive and, alongside it, the restore kit's
	// manifests (same prefix / claim). Immutable.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="source is immutable"
	Source RestoreSpec `json:"source"`
	// TargetDomain overrides the restored SambaDomain's name. Empty means the name recorded in the backup's
	// restore kit (restore the domain as it was). The restored domain keeps its original name and IP.
	// Immutable.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="targetDomain is immutable"
	// +optional
	TargetDomain string `json:"targetDomain,omitempty"`
	// RestoreObjects also re-applies the domain's CRs (users, groups, GPOs, file servers…) from the restore
	// kit once the DC is back, not just the DC. Default true. Immutable.
	// +kubebuilder:default=true
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="restoreObjects is immutable"
	// +optional
	RestoreObjects *bool `json:"restoreObjects,omitempty"`
	// TempDCSet names the throwaway DC set that first restores the archive (pod <domain>-<tempDCSet>-0),
	// before the final DC joins under the original name. Only used when restoreOriginalDCName is true.
	// Must not collide with the restored set. Immutable.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=13
	// +kubebuilder:default=restoretmp
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="tempDCSet is immutable"
	// +optional
	TempDCSet string `json:"tempDCSet,omitempty"`
	// RestoredDCName is the DC set name of the restored domain's permanent DC. Set it to restore FAST, directly
	// onto a DC of this name (no temporary DC, no rename dance — ~2 min): the restored domain keeps its data,
	// SID and all objects, only the DC's own name differs from the backup. It must NOT equal the backup's own
	// DC name (samba-tool refuses to restore under a name already in the backup, to avoid a USN rollback) —
	// reclaiming the original name instead needs restoreOriginalDCName. Empty + restoreOriginalDCName false is
	// refused (the restore makes you choose). Immutable.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=13
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="restoredDCName is immutable"
	// +optional
	RestoredDCName string `json:"restoredDCName,omitempty"`
	// RestoreOriginalDCName reclaims the backup's ORIGINAL DC name via the orchestrated dance: restore onto a
	// temporary DC (tempDCSet), free the original name, then join a fresh DC under it and demote the temp. The
	// domain comes back as if nothing changed (same DC name + IP), with a fresh identity (invocationId/krbtgt
	// rotated — desirable in DR). Slower (a DC join must converge). Mutually exclusive with restoredDCName.
	// Immutable.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="restoreOriginalDCName is immutable"
	// +optional
	RestoreOriginalDCName *bool `json:"restoreOriginalDCName,omitempty"`
	// RequestID makes the restore idempotent: once a restore with this ID has completed, re-reconciling does
	// not start another (spec.restore lingers on the domain after success). Immutable.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="requestID is immutable"
	RequestID string `json:"requestID"`
}

// RestoreStep records one step of the orchestration, in order, with its state and timings — a sequence,
// which Kubernetes conditions are not meant to represent.
type RestoreStep struct {
	// Name of the step (matches a RestorePhase, e.g. RestoreTemp).
	Name string `json:"name"`
	// State of the step.
	State RestoreStepState `json:"state"`
	// +optional
	Message string `json:"message,omitempty"`
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`
	// +optional
	FinishedAt *metav1.Time `json:"finishedAt,omitempty"`
}

// SambaDomainRestoreStatus is the observed state. It is a hint, not the source of truth: on resume the
// operator re-reads the directory (who holds the FSMO roles, which DCs exist) before acting, so a status
// that says "roles transferred" when the transfer only half-succeeded cannot cause FSMO double-holding.
type SambaDomainRestoreStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Phase is the current phase of the orchestration.
	// +optional
	Phase RestorePhase `json:"phase,omitempty"`
	// FinalDCSet is the resolved DC set name of the restored domain's permanent DC, decided at RestoreTemp from
	// the spec and the backup's own DC name (restoredDCName for a fast restore, or the backup's original name
	// when restoreOriginalDCName reclaims it). Recorded so the later phases agree on the name across resumes.
	// +optional
	FinalDCSet string `json:"finalDCSet,omitempty"`
	// RequestID reflected here; once Completed for a requestID the controller does not start another.
	// +optional
	RequestID string `json:"requestID,omitempty"`
	// Steps is the ordered orchestration history.
	// +listType=map
	// +listMapKey=name
	// +optional
	Steps []RestoreStep `json:"steps,omitempty"`
	// Conditions are the summary only: Progressing, Completed, Failed.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sdr
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.targetDomain`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Completed",type=string,JSONPath=`.status.conditions[?(@.type=="Completed")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SambaDomainRestore is the disaster-recovery trigger: apply one pointing at a backup and the operator
// recreates the whole domain from the backup's data archive + restore kit — the DC under its original name
// (via a temporary DC), then its objects. The user owns the (immutable) spec; the operator
// writes the status, which carries the resumable progress in etcd.
type SambaDomainRestore struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaDomainRestoreSpec   `json:"spec"`
	Status            SambaDomainRestoreStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaDomainRestoreList contains a list of SambaDomainRestore.
type SambaDomainRestoreList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaDomainRestore `json:"items"`
}

func init() {
	registerTypes(&SambaDomainRestore{}, &SambaDomainRestoreList{})
}
