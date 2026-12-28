package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaDomainBackupTemplate is the SambaDomainBackup spec stamped out on each scheduled tick. It omits
// domainRef (taken from the SambaScheduledBackup) and existingClaimName (each run gets its own archive).
type SambaDomainBackupTemplate struct {
	// Storage of the volume that holds each archive.
	// +optional
	Storage StorageSpec `json:"storage,omitempty"`
	// StorageTarget, when set, uploads each archive to an S3(-compatible) bucket after the backup (see
	// SambaDomainBackup). The operator only references the credentials Secret, never reads it.
	// +optional
	StorageTarget *S3Target `json:"storageTarget,omitempty"`
	// Include selects what each backup captures (see SambaDomainBackup). Defaults to Data + Manifests.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:default={Data,Manifests}
	// +optional
	Include []BackupContent `json:"include,omitempty"`
}

// BackupRetentionSpec prunes the backups a schedule owns.
type BackupRetentionSpec struct {
	// MaxBackups keeps at most this many most-recent SambaDomainBackup objects owned by this schedule;
	// older ones are deleted after each new backup (their owned archive PVCs cascade with them).
	// +kubebuilder:validation:Minimum=1
	MaxBackups int `json:"maxBackups"`
}

// SambaScheduledBackupSpec defines a recurring backup of a SambaDomain. It is the CloudNativePG
// ScheduledBackup pattern: a cron that stamps out SambaDomainBackup objects and (optionally) prunes old
// ones. Use a plain SambaDomainBackup for a one-shot backup.
type SambaScheduledBackupSpec struct {
	// Schedule is a standard five-field cron expression (minute hour day-of-month month day-of-week), in the
	// operator's time zone, e.g. "0 2 * * *" for 02:00 every day.
	Schedule string `json:"schedule"`
	// Suspend pauses scheduling when true (a backup already running is not affected).
	// +optional
	Suspend *bool `json:"suspend,omitempty"`
	// Immediate takes one backup as soon as the schedule is created, in addition to the cron.
	// +optional
	Immediate *bool `json:"immediate,omitempty"`
	// DomainRef is the SambaDomain to back up, in the same namespace.
	DomainRef LocalRef `json:"domainRef"`
	// Template is the SambaDomainBackup spec stamped out on each tick.
	// +optional
	Template SambaDomainBackupTemplate `json:"template,omitempty"`
	// Retention, when set, prunes older owned backups after each new one.
	// +optional
	Retention *BackupRetentionSpec `json:"retention,omitempty"`
}

// SambaScheduledBackupStatus is the observed state.
type SambaScheduledBackupStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// LastScheduleTime is when the most recent backup was created by this schedule.
	// +optional
	LastScheduleTime *metav1.Time `json:"lastScheduleTime,omitempty"`
	// NextScheduleTime is when the next backup is due.
	// +optional
	NextScheduleTime *metav1.Time `json:"nextScheduleTime,omitempty"`
	// LastBackupName is the name of the most recent SambaDomainBackup created by this schedule.
	// +optional
	LastBackupName string `json:"lastBackupName,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=ssb
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domainRef.name`
// +kubebuilder:printcolumn:name="Schedule",type=string,JSONPath=`.spec.schedule`
// +kubebuilder:printcolumn:name="Suspended",type=boolean,JSONPath=`.spec.suspend`
// +kubebuilder:printcolumn:name="Last Backup",type=date,JSONPath=`.status.lastScheduleTime`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SambaScheduledBackup creates SambaDomainBackup objects on a cron schedule and prunes old ones.
type SambaScheduledBackup struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaScheduledBackupSpec   `json:"spec"`
	Status            SambaScheduledBackupStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaScheduledBackupList contains a list of SambaScheduledBackup.
type SambaScheduledBackupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaScheduledBackup `json:"items"`
}

func init() {
	registerTypes(&SambaScheduledBackup{}, &SambaScheduledBackupList{})
}
