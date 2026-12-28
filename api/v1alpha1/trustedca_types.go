package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaTrustedCASpec publishes an external CA into the directory's PKI trust stores so that certificates it
// issues are trusted by the domain (PKINIT / smart-card logon, EAP-TLS). The CA itself stays external
// (Vault/OpenBAO, cert-manager); cnds only publishes its certificate (decisions 0017, 0020). Applied
// by the DC agent on a Managed domain only.
type SambaTrustedCASpec struct {
	DomainRef LocalRef `json:"domainRef"`
	// CASecretRef points to a Secret holding the CA certificate(s) in PEM. A cert-manager CA Secret fits
	// (key ca.crt). Every CERTIFICATE block found is published.
	CASecretRef corev1.LocalObjectReference `json:"caSecretRef"`
	// Key in the Secret holding the PEM.
	// +kubebuilder:default=ca.crt
	// +optional
	Key string `json:"key,omitempty"`
	// NTAuth publishes into CN=NTAuthCertificates (enterprise trust: lets certificates issued by this CA be
	// used for certificate logon / PKINIT).
	// +kubebuilder:default=true
	// +optional
	NTAuth *bool `json:"ntAuth,omitempty"`
	// RootStore publishes into CN=Certification Authorities (the domain's trusted-root distribution point).
	// +kubebuilder:default=true
	// +optional
	RootStore *bool `json:"rootStore,omitempty"`
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// SambaTrustedCAStatus is the observed state.
type SambaTrustedCAStatus struct {
	// PublishedSerials of the certificates currently published (hex, upper-case).
	// +optional
	PublishedSerials []string `json:"publishedSerials,omitempty"`
	// PublishedThumbprints are the SHA-256 fingerprints (hex) of the certificates this resource published,
	// the stable identity used to reconcile and remove NTAuth entries across resources (S-10). Serials are
	// not unique across CAs; thumbprints are.
	// +optional
	PublishedThumbprints []string `json:"publishedThumbprints,omitempty"`
	// NTAuthDN is the NTAuthCertificates object when NTAuth publishing is active.
	// +optional
	NTAuthDN string `json:"ntAuthDN,omitempty"`
	// RootStoreDNs are the per-CA objects created under Certification Authorities.
	// +optional
	RootStoreDNs []string `json:"rootStoreDNs,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=stca
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domainRef.name`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// SambaTrustedCA publishes an external CA into a Managed domain's PKI trust stores.
type SambaTrustedCA struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaTrustedCASpec   `json:"spec"`
	Status            SambaTrustedCAStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaTrustedCAList contains a list of SambaTrustedCA.
type SambaTrustedCAList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaTrustedCA `json:"items"`
}

func init() {
	registerTypes(&SambaTrustedCA{}, &SambaTrustedCAList{})
}
