package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaCertRevocationSpec requests the revocation of one certificate on the PKI backing a SambaCertEnrollment.
// Revocation is a terminal, one-shot action: once the certificate is revoked the resource stays Ready and the
// operator does nothing further. Deleting the resource does NOT un-revoke anything (revocation is permanent on
// the CA); it only drops the record.
//
// The operator never talks to OpenBao itself: it runs a short-lived Job (the ces-server
// image in --revoke mode) with a revoke-scoped token mounted by the kubelet, which calls <mount>/revoke. The
// mount's auto_rebuild then regenerates the CRL, so the cRLDistributionPoint already embedded in the issued
// certificate surfaces the revocation to Windows clients with no further step.
type SambaCertRevocationSpec struct {
	// EnrollmentRef is the SambaCertEnrollment (same namespace) whose OpenBao PKI issued the certificate. It
	// supplies the OpenBao address and mount, and — via its openbao.revokeTokenSecretRef — the token the revoke
	// Job uses. Immutable.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="enrollmentRef is immutable"
	EnrollmentRef LocalRef `json:"enrollmentRef"`
	// SerialNumber is the certificate serial to revoke, in OpenBao's canonical colon-hex form
	// (e.g. "3f:2a:1c:..."), as shown by the issued certificate or `bao list <mount>/certs`. Immutable.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="serialNumber is immutable"
	SerialNumber string `json:"serialNumber"`
	// Reason is a free-text note recorded on the resource for audit (who/why). OpenBao's revoke endpoint does
	// not take a reason code, so this is informational only.
	// +optional
	Reason string `json:"reason,omitempty"`
}

// SambaCertRevocationStatus is the observed state.
type SambaCertRevocationStatus struct {
	// RevocationTime is when the CA recorded the revocation (RFC3339), as reported by OpenBao.
	// +optional
	RevocationTime string `json:"revocationTime,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Conditions: "Ready" is True once the certificate is revoked (reason "Revoked"); False with reason
	// "RevokeFailed" / "EnrollmentNotReady" / "InvalidConfiguration" while it is not.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=scr,path=sambacertrevocations
// +kubebuilder:printcolumn:name="Enrollment",type=string,JSONPath=`.spec.enrollmentRef.name`
// +kubebuilder:printcolumn:name="Serial",type=string,JSONPath=`.spec.serialNumber`
// +kubebuilder:printcolumn:name="Revoked",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="At",type=string,JSONPath=`.status.revocationTime`

// SambaCertRevocation revokes a certificate on the OpenBao PKI of a SambaCertEnrollment.
type SambaCertRevocation struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaCertRevocationSpec   `json:"spec"`
	Status            SambaCertRevocationStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaCertRevocationList contains a list of SambaCertRevocation.
type SambaCertRevocationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaCertRevocation `json:"items"`
}

func init() {
	registerTypes(&SambaCertRevocation{}, &SambaCertRevocationList{})
}
