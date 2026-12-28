package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaComputerSpec declares a domain computer (machine) account and has the in-DC agent emit an
// Offline Domain Join (ODJ) blob for it, so a machine can join the domain offline — at first boot of a VM,
// from a golden image, or in an air-gap — without an interactive credential and without NTLM.
//
// The agent creates the computer object in the directory and writes the ODJ blob into a Secret by
// delete+create, stamping the owner reference itself; the operator that requests it never reads the Secret
// . Managed mode only.
type SambaComputerSpec struct {
	// DomainRef is the SambaDomain (same namespace) the computer account belongs to.
	DomainRef LocalRef `json:"domainRef"`

	// Name is the computer (NetBIOS) name, e.g. POSTE01. It is uppercased for the NetBIOS/sAMAccountName
	// (`POSTE01$`) and forms the dNSHostName (`poste01.<zone>`). NetBIOS names are at most 15 characters.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9-]{0,14}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="name is immutable"
	Name string `json:"name"`

	// OURef optionally places the computer object under a SambaOrganizationalUnit; absent, it is created
	// under the domain's computer container (spec.directory.defaultComputerOURef if set, else the managed
	// root OU). GPOs linked to that OU then apply to the machine.
	// +optional
	OURef *LocalRef `json:"ouRef,omitempty"`

	// ODJBlobSecretName is the Secret the agent writes with the Offline Domain Join blob (key `odj.blob`,
	// base64 of the djoin-compatible provisioning blob). The in-DC agent writes it by delete+create and
	// stamps the owner reference itself, so the operator that requests it never reads the Secret.
	// The blob carries the machine account password: treat the Secret as single-use —
	// apply it to exactly one machine, and regenerate (recreate this resource) if the machine is reimaged.
	// +kubebuilder:validation:MinLength=1
	ODJBlobSecretName string `json:"odjBlobSecretName"`

	// DeletionPolicy decides what happens to the AD computer object when this resource is deleted:
	// Delete (default) removes it, Orphan leaves it in place.
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// SambaComputerStatus reports the computer account's directory identity and the blob Secret.
type SambaComputerStatus struct {
	DirectoryStatus `json:",inline"`

	// NetbiosName is the computer's NetBIOS/sAMAccountName (UPPER(name) + "$").
	// +optional
	NetbiosName string `json:"netbiosName,omitempty"`

	// BlobSecretRef is the name of the Secret carrying the ODJ blob, once written.
	// +optional
	BlobSecretRef string `json:"blobSecretRef,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=scomp
// +kubebuilder:printcolumn:name="Name",type=string,JSONPath=`.spec.name`
// +kubebuilder:printcolumn:name="Secret",type=string,JSONPath=`.status.blobSecretRef`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// SambaComputer declares a domain computer account and an Offline Domain Join (ODJ) blob for it.
type SambaComputer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   SambaComputerSpec   `json:"spec,omitempty"`
	Status SambaComputerStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaComputerList contains a list of SambaComputer.
type SambaComputerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaComputer `json:"items"`
}

func init() {
	registerTypes(&SambaComputer{}, &SambaComputerList{})
}
