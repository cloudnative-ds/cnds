package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// SambaSiteSpec declares an Active Directory site and the IP subnets mapped to it. AD matches a client's IP
// to a subnet to a site, so domain members (and the DC-Locator) prefer a DC in their own site. A domain
// starts with a single Default-First-Site-Name; create more sites to make a multi-subnet (or multi-cluster)
// domain site-aware.
type SambaSiteSpec struct {
	// DomainRef is the SambaDomain (same namespace) this site belongs to.
	DomainRef LocalRef `json:"domainRef"`

	// Name is the site's name (the CN under CN=Sites,CN=Configuration), e.g. "Paris". Immutable.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="name is immutable"
	Name string `json:"name"`

	// Subnets are the IP subnets (CIDR) mapped to this site, e.g. ["10.0.1.0/24", "2001:db8::/64"]. The set
	// is enforced: a subnet dropped from the list is unbound from the site. A subnet belongs to one site.
	// +optional
	// +kubebuilder:validation:items:Pattern=`^[0-9a-fA-F:.]+/[0-9]{1,3}$`
	Subnets []string `json:"subnets,omitempty"`

	// DeletionPolicy decides the site's fate when this resource is deleted. Delete (default) removes the site
	// and its subnets; Orphan leaves them. The built-in Default-First-Site-Name is never removed.
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// SambaSiteStatus reports the site's applied subnets.
type SambaSiteStatus struct {
	DirectoryStatus `json:",inline"`
	// AppliedSubnets are the subnets currently bound to the site.
	// +optional
	AppliedSubnets []string `json:"appliedSubnets,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=ssite
// +kubebuilder:printcolumn:name="Site",type=string,JSONPath=`.spec.name`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// SambaSite is an Active Directory site (and its subnets) of a Managed domain.
type SambaSite struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaSiteSpec   `json:"spec"`
	Status            SambaSiteStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaSiteList contains a list of SambaSite.
type SambaSiteList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaSite `json:"items"`
}

func init() {
	registerTypes(&SambaSite{}, &SambaSiteList{})
}
