package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaTrustSpec declares an Active Directory trust between a local cnds domain and a foreign domain
// (another cnds forest, or a Windows AD). The foreign domain is described like any external domain
// (realm, NetBIOS, reachable DCs, and a Secret with credentials allowed to create the trust), the same shape
// as SambaFileServer.externalDomain and SambaDomainRO.source.
//
// Cross-forest resolution: the trust create (and runtime authentication across it) needs each forest to
// resolve the OTHER forest's AD records, including the `_msdcs` DC-locator zone, WITHOUT a forwarding loop.
// Samba's internal DNS only has a single global forwarder, so the local SambaDomain must run `dns.backend:
// bind9` and carry a `dns.conditionalForwarders` entry for the remote realm (the controller wires it from
// spec.remote when absent). See reference/trust.md.
type SambaTrustSpec struct {
	// DomainRef is the local SambaDomain (same namespace) the trust is created on.
	DomainRef LocalRef `json:"domainRef"`
	// Remote is the trusted foreign domain: realm, netbiosName, dcAddresses[], and joinSecretRef — a Secret
	// (keys username/password) with an account of the remote domain authorized to create a trust (a Domain
	// Admin of the remote forest root). Delete the Secret after the trust is established.
	Remote ExternalDomainSpec `json:"remote"`
	// Type is the trust type: `external` (a single domain, SID-filtered by default) or `forest` (a
	// transitive forest-to-forest trust between forest roots).
	// +optional
	// +kubebuilder:default=external
	// +kubebuilder:validation:Enum=external;forest
	Type TrustType `json:"type,omitempty"`
	// Direction is the trust direction from the local domain's point of view: `incoming` (the remote trusts
	// us), `outgoing` (we trust the remote), or `both`.
	// +optional
	// +kubebuilder:default=both
	// +kubebuilder:validation:Enum=incoming;outgoing;both
	Direction TrustDirection `json:"direction,omitempty"`
	// DeletionPolicy decides what happens to the AD trust when this resource is deleted: `Delete` (default,
	// `samba-tool domain trust delete`) or `Orphan` (leave the trust in the directory).
	// +optional
	// +kubebuilder:default=Delete
	// +kubebuilder:validation:Enum=Delete;Orphan
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// TrustType is the kind of AD trust.
type TrustType string

const (
	// TrustTypeExternal is a non-transitive trust to a single domain.
	TrustTypeExternal TrustType = "external"
	// TrustTypeForest is a transitive forest-to-forest trust.
	TrustTypeForest TrustType = "forest"
)

// TrustDirection is the direction of an AD trust from the local domain's point of view.
type TrustDirection string

const (
	// TrustDirectionIncoming means the remote domain trusts the local domain.
	TrustDirectionIncoming TrustDirection = "incoming"
	// TrustDirectionOutgoing means the local domain trusts the remote domain.
	TrustDirectionOutgoing TrustDirection = "outgoing"
	// TrustDirectionBoth is a two-way trust.
	TrustDirectionBoth TrustDirection = "both"
)

// SambaTrustStatus is the observed state.
type SambaTrustStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// TrustedRealm echoes the remote realm (upper-cased), for display.
	// +optional
	TrustedRealm string `json:"trustedRealm,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=st
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domainRef`
// +kubebuilder:printcolumn:name="Trusted",type=string,JSONPath=`.spec.remote.realm`
// +kubebuilder:printcolumn:name="Type",type=string,JSONPath=`.spec.type`
// +kubebuilder:printcolumn:name="Direction",type=string,JSONPath=`.spec.direction`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SambaTrust is an Active Directory trust from a local cnds domain to a foreign domain.
type SambaTrust struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaTrustSpec   `json:"spec"`
	Status            SambaTrustStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaTrustList contains a list of SambaTrust.
type SambaTrustList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaTrust `json:"items"`
}

func init() {
	registerTypes(&SambaTrust{}, &SambaTrustList{})
}
