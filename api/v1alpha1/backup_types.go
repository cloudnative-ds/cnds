package v1alpha1

import (
	"slices"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	BackupConditionCompleted = "Completed"

	ReasonBackupRunning   = "Running"
	ReasonBackupCompleted = "Completed"
	ReasonBackupFailed    = "Failed"
)

// SambaDomainBackupSpec describes a backup of a domain into an archive on a volume.
type SambaDomainBackupSpec struct {
	// DomainRef is the SambaDomain to back up, in the same namespace.
	DomainRef LocalRef `json:"domainRef"`
	// Storage of the volume that holds the archive. Immutable.
	// +optional
	Storage StorageSpec `json:"storage,omitempty"`
	// ExistingClaimName uses an existing PVC for the archive instead of creating one.
	// +optional
	ExistingClaimName string `json:"existingClaimName,omitempty"`
	// StorageTarget, when set, uploads the produced archive to an S3(-compatible) bucket after
	// the backup, in addition to writing it to the PVC. The upload runs in a dedicated container
	// of the backup Job; the operator only references the credentials Secret, never reads it.
	// +optional
	StorageTarget *S3Target `json:"storageTarget,omitempty"`
	// Include selects what the backup captures, as separate objects next to each other so a restore (or a
	// human) takes only what it needs. `Data` is the DC database and SYSVOL (the `samba-tool domain backup
	// online` archive) — the classic DC backup. `Manifests` is the declarative state: the SambaDomain and
	// the Samba CRs that reference it in this namespace (users, groups, group policies, file servers, cert
	// enrollments…), each neat'd (runtime fields stripped) and ready to re-apply, plus — only when `Data`
	// is also included — a `restore` manifest (a SambaDomain pre-filled with spec.restore pointing at this
	// archive). Manifests-only is a lightweight declarative snapshot; both is the full disaster-recovery kit.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:default={Data,Manifests}
	// +optional
	Include []BackupContent `json:"include,omitempty"`
}

// BackupContent is a kind of content a backup captures.
// +kubebuilder:validation:Enum=Data;Manifests
type BackupContent string

const (
	// BackupData is the DC database + SYSVOL (samba-tool online backup archive).
	BackupData BackupContent = "Data"
	// BackupManifests is the domain's Kubernetes CRs, neat'd and ready to re-apply.
	BackupManifests BackupContent = "Manifests"
)

// Includes reports whether the backup captures the given content. An empty Include (old objects created
// before the field existed) means Data only, preserving the pre-restore-kit behaviour.
func (b *SambaDomainBackup) Includes(c BackupContent) bool {
	if len(b.Spec.Include) == 0 {
		return c == BackupData
	}
	return slices.Contains(b.Spec.Include, c)
}

// S3Target describes where to push a backup archive (AWS S3 or an S3-compatible store).
type S3Target struct {
	// Bucket name.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9.-]{1,61}[A-Za-z0-9]$`
	Bucket string `json:"bucket"`
	// Region of the bucket (e.g. eu-west-1).
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]{1,30}$`
	Region string `json:"region"`
	// Endpoint overrides the S3 endpoint URL for S3-compatible stores (MinIO, Ceph RGW…). Empty = AWS.
	// +optional
	Endpoint string `json:"endpoint,omitempty"`
	// Prefix (key prefix) under which the archive is stored. Optional, no leading slash.
	// +optional
	Prefix string `json:"prefix,omitempty"`
	// CredentialsSecretRef is a Secret in the same namespace holding keys AWS_ACCESS_KEY_ID and
	// AWS_SECRET_ACCESS_KEY. Mounted as env into the upload container; never read by the operator.
	CredentialsSecretRef LocalRef `json:"credentialsSecretRef"`
}

// SambaDomainBackupStatus is the observed state.
type SambaDomainBackupStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// ClaimName of the volume holding the archive.
	// +optional
	ClaimName string `json:"claimName,omitempty"`
	// FileName of the archive within the volume.
	// +optional
	FileName string `json:"fileName,omitempty"`
	// DomainSID captured by the backup.
	// +optional
	DomainSID string `json:"domainSID,omitempty"`
	// KitHash is the SHA-256 of the restore kit's manifests, recorded by the operator at backup completion.
	// The restore refuses a kit whose hash no longer matches, so a hand-edited kit ConfigMap cannot smuggle
	// extra directory objects (a SambaUser, SambaGroup) into a restore (R-14).
	// +optional
	KitHash string `json:"kitHash,omitempty"`
	// +optional
	CompletionTime *metav1.Time `json:"completionTime,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sdb
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domainRef.name`
// +kubebuilder:printcolumn:name="Completed",type=string,JSONPath=`.status.conditions[?(@.type=="Completed")].status`
// +kubebuilder:printcolumn:name="File",type=string,JSONPath=`.status.fileName`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SambaDomainBackup is a point-in-time backup of a SambaDomain.
type SambaDomainBackup struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaDomainBackupSpec   `json:"spec"`
	Status            SambaDomainBackupStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaDomainBackupList contains a list of SambaDomainBackup.
type SambaDomainBackupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaDomainBackup `json:"items"`
}

// RestoreSpec points a new domain at a backup archive to restore from, instead of provisioning a fresh
// domain. Exactly one source must be set.
// +kubebuilder:validation:XValidation:rule="[has(self.backupRef), has(self.fromS3), has(self.fromPVC)].filter(x, x).size() == 1",message="restore: set exactly one of backupRef, fromS3 or fromPVC"
type RestoreSpec struct {
	// BackupRef is a SambaDomainBackup in the same namespace. Its archive is restored onto the first DC.
	// +optional
	BackupRef *LocalRef `json:"backupRef,omitempty"`
	// FromS3 restores directly from an archive in object storage, with no in-cluster SambaDomainBackup
	// object. This is the disaster-recovery path: when the cluster (and its backup objects) are lost but the
	// S3 copy survives, a new domain restores straight from the bucket. An init container pulls the archive
	// before the first DC restores.
	// +optional
	FromS3 *S3Source `json:"fromS3,omitempty"`
	// FromPVC restores from an archive already present on a PVC — one you placed there by hand (e.g. after
	// pulling it from object storage) or a surviving backup PVC whose SambaDomainBackup object is gone.
	// +optional
	FromPVC *PVCSource `json:"fromPVC,omitempty"`
}

// S3Source locates a backup archive in an S3(-compatible) bucket for a restore.
type S3Source struct {
	// Bucket name.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9.-]{1,61}[A-Za-z0-9]$`
	Bucket string `json:"bucket"`
	// Region of the bucket (e.g. eu-west-1).
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]{1,30}$`
	Region string `json:"region"`
	// Endpoint overrides the S3 endpoint URL for S3-compatible stores (MinIO, Ceph RGW…). Empty = AWS.
	// +optional
	Endpoint string `json:"endpoint,omitempty"`
	// Key is the full object key of the archive (e.g. corp/corp-2026-11-22.tar.bz2).
	Key string `json:"key"`
	// CredentialsSecretRef is a Secret in the same namespace holding keys AWS_ACCESS_KEY_ID and
	// AWS_SECRET_ACCESS_KEY. Mounted as env into the pull container; never read by the operator.
	CredentialsSecretRef LocalRef `json:"credentialsSecretRef"`
}

// PVCSource locates a backup archive already present on a PersistentVolumeClaim.
type PVCSource struct {
	// ClaimName of the PVC holding the archive.
	ClaimName string `json:"claimName"`
	// FileName of the archive within the volume.
	FileName string `json:"fileName"`
}

func init() {
	registerTypes(&SambaDomainBackup{}, &SambaDomainBackupList{})
}
