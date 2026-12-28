package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaPasswordPolicySpec declares a fine-grained password policy — an Active Directory Password Settings
// Object (PSO) — that overrides the domain default for the users and groups it applies to. Managed domains
// only. Several PSOs can apply to one user; the one with the LOWEST precedence wins.
type SambaPasswordPolicySpec struct {
	// DomainRef is the Managed SambaDomain this PSO belongs to.
	DomainRef LocalRef `json:"domainRef"`
	// Precedence resolves conflicts when several PSOs (or a PSO and the domain default) apply to the same user:
	// the PSO with the LOWEST precedence takes effect (msDS-PasswordSettingsPrecedence).
	// +kubebuilder:validation:Minimum=1
	Precedence int32 `json:"precedence"`
	// Policy is the password/lockout settings this PSO enforces. A PSO always carries concrete values; a field
	// left unset takes the value the domain currently has at creation (a PSO has no "inherit" — unlike the
	// domain default in SambaDomain.spec.passwordPolicy, where unset means "leave unchanged").
	Policy PasswordPolicySpec `json:"policy"`
	// AppliesTo are the users and groups this PSO governs (msDS-PSOAppliesTo); the set is enforced (a target
	// linked out of band is unlinked). Each is a SambaUser or SambaGroup of the same namespace and domain.
	// +kubebuilder:validation:MinItems=1
	AppliesTo []GroupMember `json:"appliesTo"`
	// DeletionPolicy: Delete (default) removes the PSO from the directory; Orphan leaves it in place.
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// SambaPasswordPolicyStatus is the observed state.
type SambaPasswordPolicyStatus struct {
	// PSOName is the Password Settings Object name created in the directory (the resource name).
	// +optional
	PSOName string `json:"psoName,omitempty"`
	// AppliedTo lists the sAMAccountNames the PSO is currently linked to.
	// +optional
	AppliedTo []string `json:"appliedTo,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=spp,path=sambapasswordpolicies
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 60",message="name must be at most 60 characters (it becomes the PSO name)"
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domainRef.name`
// +kubebuilder:printcolumn:name="Precedence",type=integer,JSONPath=`.spec.precedence`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// SambaPasswordPolicy is a fine-grained password policy (PSO) applied to specific users/groups.
type SambaPasswordPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaPasswordPolicySpec   `json:"spec"`
	Status            SambaPasswordPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaPasswordPolicyList contains a list of SambaPasswordPolicy.
type SambaPasswordPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaPasswordPolicy `json:"items"`
}

func init() {
	registerTypes(&SambaPasswordPolicy{}, &SambaPasswordPolicyList{})
}
