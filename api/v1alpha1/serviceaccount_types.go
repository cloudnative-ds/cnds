package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaServiceAccountSpec declares a read-only directory service account and a single consumable connection
// Secret for an external consumer — an identity provider (Keycloak, Authentik, …) federating on the domain,
// a RADIUS server, or any app that binds to LDAP. It is the primitive the identity-federation bridge
// builds on. The account has standard directory-read rights only; no write, no privileged group.
type SambaServiceAccountSpec struct {
	// DomainRef is the SambaDomain this account belongs to (same namespace).
	DomainRef LocalRef `json:"domainRef"`
	// SAMAccountName of the bind account. Immutable.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="sAMAccountName is immutable"
	SAMAccountName string `json:"sAMAccountName"`
	// OURef places the account in a SambaOrganizationalUnit; absent means directly under rootOU.
	// +optional
	OURef *LocalRef `json:"ouRef,omitempty"`
	// ServicePrincipalNames are managed on the account, for consumers that validate Kerberos/SPNEGO tickets.
	// +optional
	ServicePrincipalNames []string `json:"servicePrincipalNames,omitempty"`
	// KeytabSecretName, when set, exports a Kerberos keytab of the account's service principals to a separate
	// Secret (key "krb5.keytab"), for an IdP doing Kerberos SSO (SPNEGO): the IdP validates incoming tickets
	// with it. It is a distinct Secret from SecretName because the in-DC agent writes the keytab by
	// delete+create (it would otherwise overwrite the connection Secret). Set ServicePrincipalNames too.
	// +optional
	KeytabSecretName string `json:"keytabSecretName,omitempty"`
	// SecretName is the single connection Secret the operator writes (keys: url, bindUser, bindDN,
	// bindPassword, baseDN, realm). It is created once with a generated password and is never read back by the
	// operator; the managed account's password is sourced from the same Secret.
	// +kubebuilder:validation:MinLength=1
	SecretName string `json:"secretName"`
	// LDAPURL overrides the directory URL advertised in the Secret. Default: ldaps://<lower-case realm>:636,
	// which resolves to the domain controller via the domain's own DNS.
	// +optional
	LDAPURL string `json:"ldapURL,omitempty"`
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// SambaServiceAccountStatus is the observed state of a SambaServiceAccount.
type SambaServiceAccountStatus struct {
	DirectoryStatus `json:",inline"`
	// SecretRef is the connection Secret, once written.
	// +optional
	SecretRef string `json:"secretRef,omitempty"`
	// ConnectionHash fingerprints the non-secret connection facts (URL, bind DN/user, base DN, realm) last
	// written to the Secret. When it changes (e.g. spec.ldapURL or samAccountName edited), the operator
	// recreates the create-once Secret so the facts are refreshed (Q-07).
	// +optional
	ConnectionHash string `json:"connectionHash,omitempty"`
	// ConnectionSecretUID is the UID of the connection Secret the operator created. A facts-change migration
	// deletes it only with this UID as a precondition, so a Secret of the same name the operator did not
	// create is never destroyed (R-01).
	// +optional
	ConnectionSecretUID string `json:"connectionSecretUID,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Account",type=string,JSONPath=`.spec.sAMAccountName`
// +kubebuilder:printcolumn:name="Secret",type=string,JSONPath=`.status.secretRef`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// SambaServiceAccount is a read-only directory bind account plus its connection Secret.
type SambaServiceAccount struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaServiceAccountSpec   `json:"spec"`
	Status            SambaServiceAccountStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaServiceAccountList contains a list of SambaServiceAccount.
type SambaServiceAccountList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaServiceAccount `json:"items"`
}

func init() {
	registerTypes(&SambaServiceAccount{}, &SambaServiceAccountList{})
}
