package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaGMSASpec declares a Group Managed Service Account: a shared AD service identity whose password the DC
// rotates automatically (from the KDS root key). Authorized principals retrieve the current password over
// LDAP; a Linux service turns it into a keytab and authenticates as the account, a Windows container host
// uses it through the gMSA webhook. Applied by the DC agent on a Managed domain (decisions 0019, 0019-gmsa).
type SambaGMSASpec struct {
	DomainRef LocalRef `json:"domainRef"`
	// DNSHostName is the service's DNS name (SPN). Defaults to <name>.<realm-zone>.
	// +optional
	DNSHostName string `json:"dnsHostName,omitempty"`
	// AllowedViewers are the principals (sAMAccountName or DN) allowed to retrieve the managed password
	// (msDS-GroupMSAMembership). The declared set is granted; a principal added here can read the password.
	// +optional
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9=,.$ _-]+$`
	AllowedViewers []string `json:"allowedViewers,omitempty"`
	// PasswordIntervalDays is the rotation interval of the managed password.
	// +kubebuilder:default=30
	// +kubebuilder:validation:Minimum=1
	// +optional
	PasswordIntervalDays int `json:"passwordIntervalDays,omitempty"`
	// Keytab, when set, deploys a provider pod that joins the domain (its machine account becomes an
	// authorized viewer automatically) and maintains a keytab of this gMSA in a Secret for Linux consumers
	// to mount.
	// +optional
	Keytab *GMSAKeytabDelivery `json:"keytab,omitempty"`
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// GMSAKeytabDelivery configures the keytab provider.
type GMSAKeytabDelivery struct {
	// JoinSecretRef holds the one-time credentials the provider uses to join the domain (e.g. Administrator).
	JoinSecretRef corev1.LocalObjectReference `json:"joinSecretRef"`
	// JoinUsernameKey in the join Secret (optional; defaults to Administrator).
	// +optional
	JoinUsernameKey string `json:"joinUsernameKey,omitempty"`
	// JoinPasswordKey in the join Secret.
	// +kubebuilder:default=password
	// +optional
	JoinPasswordKey string `json:"joinPasswordKey,omitempty"`
	// SecretName is the Secret that will hold the keytab (key "krb5.keytab"). Defaults to <name>-keytab.
	// +optional
	SecretName string `json:"secretName,omitempty"`
	// RefreshInterval between password re-fetches. Defaults to 1h.
	// +optional
	RefreshInterval string `json:"refreshInterval,omitempty"`
	// Scheduling constrains where the provider pod runs.
	// +optional
	Scheduling SchedulingSpec `json:"scheduling,omitempty"`
}

// SambaGMSAStatus is the observed state.
type SambaGMSAStatus struct {
	// SAMAccountName of the account (always ends with "$").
	// +optional
	SAMAccountName string `json:"samAccountName,omitempty"`
	// DN of the account.
	// +optional
	DN string `json:"dn,omitempty"`
	// Viewers currently authorized to retrieve the password.
	// +optional
	Viewers []string `json:"viewers,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sgmsa,path=sambagmsas
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 15",message="name must be at most 15 characters: it is the keytab provider's NetBIOS computer name"
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domainRef.name`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Account",type=string,JSONPath=`.status.samAccountName`

// SambaGMSA is a Group Managed Service Account of a Managed domain.
type SambaGMSA struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaGMSASpec   `json:"spec"`
	Status            SambaGMSAStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaGMSAList contains a list of SambaGMSA.
type SambaGMSAList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaGMSA `json:"items"`
}

func init() {
	registerTypes(&SambaGMSA{}, &SambaGMSAList{})
}

// ProviderNetbios is the NetBIOS machine name of the keytab provider (<=15 chars, distinct from the gMSA).
func (g *SambaGMSA) ProviderNetbios() string {
	var b []byte
	for _, r := range g.Name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			if r >= 'a' && r <= 'z' {
				r -= 32
			}
			b = append(b, byte(r))
		}
		if len(b) >= 13 {
			break
		}
	}
	if len(b) == 0 {
		b = []byte("GMSA")
	}
	return string(b) + "KT"
}

// ProviderAccount is the sAMAccountName of the provider machine account (an authorized password viewer).
func (g *SambaGMSA) ProviderAccount() string { return g.ProviderNetbios() + "$" }

// KeytabSecretName is the Secret that holds the gMSA keytab.
func (g *SambaGMSA) KeytabSecretName() string {
	if g.Spec.Keytab != nil && g.Spec.Keytab.SecretName != "" {
		return g.Spec.Keytab.SecretName
	}
	return g.Name + "-keytab"
}
