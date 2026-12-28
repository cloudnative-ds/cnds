package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Directory objects are applied by the agent of the DC pod, only when the domain is Managed.
// They live in the same namespace as their SambaDomain.

// Condition reasons shared by directory objects.
const (
	ReasonApplied           = "Applied"
	ReasonDomainNotFound    = "DomainNotFound"
	ReasonDomainDetached    = "DomainDetached"
	ReasonAlreadyExists     = "AlreadyExists"
	ReasonSecretNotFound    = "SecretNotFound"
	ReasonReferenceNotReady = "ReferenceNotReady"
	ReasonDirectoryError    = "DirectoryError"

	// AnnotationAdopt lets a resource take over an existing AD object of the same name.
	AnnotationAdopt = "cnds.dev/adopt"
	// DirectoryFinalizer removes the AD object (deletionPolicy Delete) before the resource goes away.
	DirectoryFinalizer = "cnds.dev/directory"
)

// DeletionPolicy tells what happens to the AD object when the resource is deleted.
// +kubebuilder:validation:Enum=Delete;Orphan
type DeletionPolicy string

const (
	DeletionDelete DeletionPolicy = "Delete"
	DeletionOrphan DeletionPolicy = "Orphan"
)

// LocalRef points to an object of the same namespace.
type LocalRef struct {
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// DirectoryPolicy holds the guardrails of directory objects (SambaDomain.spec.directory).
type DirectoryPolicy struct {
	// RootOU is the organizational unit, under the domain root, where every managed object lives.
	// Objects outside it (built-in accounts and groups, objects created by hand) are never touched.
	// +kubebuilder:default=cnds
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`
	// +optional
	RootOU string `json:"rootOU,omitempty"`

	// MachineAccountQuota is the value of the domain's ms-DS-MachineAccountQuota: how many computer accounts
	// an ordinary authenticated user may create. AD defaults to 10, which lets any user mint machine accounts
	// (a stepping stone for impersonation, S-01). cnds provisions a NEW domain with 0 unless this is set,
	// since it joins its own machines through a delegated account, not the per-user quota. It is applied only
	// at first provision: an existing domain is never changed silently (its current value is reported in
	// status); set this explicitly to change one. A negative value is treated as unset.
	// +kubebuilder:validation:Minimum=0
	// +optional
	MachineAccountQuota *int32 `json:"machineAccountQuota,omitempty"`

	// DefaultComputerOURef redirects where computer accounts joined WITHOUT an explicit target OU land —
	// a Windows domain join, or `net ads join` with no createcomputer= — by repointing the domain's
	// "Computers" well-known object (the AD `redircmp` target) at the referenced SambaOrganizationalUnit.
	// Without this, such machines go to the built-in CN=Computers container, which no SambaGroupPolicy can
	// be linked to, so OU-linked GPOs never reach them (gpo-ou-findings #2). The OU must be Ready. Acts only
	// when set (house style: an existing domain is never changed silently); clearing it leaves the current
	// container in place — point it back to a CN=Computers-backed OU, or reset the redirect by hand, to undo.
	// Managed domains only, applied by the PDC holder.
	// +optional
	DefaultComputerOURef *LocalRef `json:"defaultComputerOURef,omitempty"`

	// AllowedBuiltinGroups is the allowlist of built-in groups (e.g. "Domain Admins", "Backup Operators")
	// that a SambaGroup may join via its spec.memberOf — the ONLY sanctioned way the operator writes a
	// membership OUTSIDE RootOU. Empty (default) = fully confined: no SambaGroup can target any built-in.
	// This is the audited door; a SambaGroup referencing a built-in not listed here is refused
	// (BuiltinGroupNotAllowed). The operator only ever manages a managed group's OWN membership in the
	// built-in — never the built-in's other members or ACLs.
	// +optional
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`
	AllowedBuiltinGroups []string `json:"allowedBuiltinGroups,omitempty"`

	// LAPS opts the domain into Windows LAPS. The operator extends the AD schema with the Windows LAPS
	// (msLAPS-*) attributes so domain-joined Windows machines can back up their local administrator password
	// into their own computer object. The password itself is rotated and written by the built-in Windows LAPS
	// client (driven by a GPO) and read back with the native Windows tooling (Get-LapsADPassword); the
	// operator only prepares the directory — it never reads or stores the password. See the LAPS guide.
	// +optional
	LAPS *LAPSPolicy `json:"laps,omitempty"`
}

// LAPSPolicy configures Windows LAPS support on the domain.
type LAPSPolicy struct {
	// SchemaExtension extends the AD schema with the Windows LAPS msLAPS-* attributes and the matching
	// control-access right (the decryption property set). It is applied once by the PDC-emulator (schema
	// master), idempotently.
	//
	// This is IRREVERSIBLE: an Active Directory schema extension cannot be removed. Back up the domain before
	// enabling it, and once true keep it true — clearing the whole `laps` block simply stops reconciling and
	// leaves the schema in place. Until this is true, the Windows LAPS client has nowhere to store the
	// password.
	// +kubebuilder:validation:XValidation:rule="self || !oldSelf",message="laps.schemaExtension cannot be turned off once enabled: AD schema extensions are irreversible"
	SchemaExtension bool `json:"schemaExtension"`
}

// DirectoryStatus is common to directory objects.
type DirectoryStatus struct {
	// ObjectGUID of the AD object: it is found by this GUID only, never by name.
	// +optional
	ObjectGUID string `json:"objectGUID,omitempty"`
	// DN of the AD object.
	// +optional
	DN string `json:"dn,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ---------------------------------------------------------------- SambaOrganizationalUnit

// SambaOrganizationalUnitSpec defines an OU under the domain's rootOU.
type SambaOrganizationalUnitSpec struct {
	DomainRef LocalRef `json:"domainRef"`
	// Name of the OU (its RDN). Immutable.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="name is immutable"
	Name string `json:"name"`
	// ParentRef is another SambaOrganizationalUnit; absent means directly under rootOU. Immutable.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="parentRef is immutable"
	// +optional
	ParentRef *LocalRef `json:"parentRef,omitempty"`
	// Description is managed when set.
	// +optional
	Description *string `json:"description,omitempty"`
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sou
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domainRef.name`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="DN",type=string,JSONPath=`.status.dn`

// SambaOrganizationalUnit is an organizational unit of a Managed domain.
type SambaOrganizationalUnit struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaOrganizationalUnitSpec `json:"spec"`
	Status            DirectoryStatus             `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaOrganizationalUnitList contains a list of SambaOrganizationalUnit.
type SambaOrganizationalUnitList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaOrganizationalUnit `json:"items"`
}

// ---------------------------------------------------------------- SambaUser

// UserFlags are userAccountControl bits managed when the flags block is present.
// +kubebuilder:validation:XValidation:rule="!(has(self.mustChangePassword) && self.mustChangePassword && has(self.passwordNeverExpires) && self.passwordNeverExpires)",message="mustChangePassword and passwordNeverExpires are mutually exclusive"
type UserFlags struct {
	// +optional
	Disabled bool `json:"disabled,omitempty"`
	// +optional
	PasswordNeverExpires bool `json:"passwordNeverExpires,omitempty"`
	// SmartcardRequired forces interactive logon with a smartcard (UF_SMARTCARD_REQUIRED). Coherent with the
	// PKINIT / smartcard-logon templates; under the Hardened profile (NTLM disabled) it makes certificate
	// logon effectively mandatory for the account.
	// +optional
	SmartcardRequired bool `json:"smartcardRequired,omitempty"`
	// MustChangePassword forces a password change at next logon (pwdLastSet=0). Applied when the operator
	// (re)writes the password; the user's own change clears it. Mutually exclusive with PasswordNeverExpires.
	// +optional
	MustChangePassword bool `json:"mustChangePassword,omitempty"`
	// AccountExpires is the instant the account expires (RFC3339). Absent = never expires. For contractor or
	// temporary accounts.
	// +optional
	AccountExpires *metav1.Time `json:"accountExpires,omitempty"`
}

// SambaUserSpec defines a user or service account. Only declared attributes are enforced.
type SambaUserSpec struct {
	DomainRef LocalRef `json:"domainRef"`
	// SAMAccountName of the account. Immutable.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="sAMAccountName is immutable"
	SAMAccountName string `json:"sAMAccountName"`
	// OURef places the account in a SambaOrganizationalUnit; absent means directly under rootOU.
	// +optional
	OURef *LocalRef `json:"ouRef,omitempty"`
	// PasswordSecretRef holds the password. It is applied at creation and whenever the Secret value changes.
	PasswordSecretRef SecretKeyRef `json:"passwordSecretRef"`
	// ServicePrincipalNames are managed when the list is present (an empty list removes every SPN).
	// +optional
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9._:/@-]+$`
	ServicePrincipalNames []string `json:"servicePrincipalNames,omitempty"`
	// Keytab, when set, exports a Kerberos keytab of the account's service principals to a Secret (key
	// "krb5.keytab") for Linux services to mount. The in-DC agent writes it by delete+create and stamps the
	// owner reference itself, so the operator that requests it never reads the Secret.
	// +optional
	Keytab *UserKeytab `json:"keytab,omitempty"`
	// +optional
	DisplayName *string `json:"displayName,omitempty"`
	// +optional
	Description *string `json:"description,omitempty"`
	// +optional
	Mail *string `json:"mail,omitempty"`
	// Flags are enforced when present.
	// +optional
	Flags *UserFlags `json:"flags,omitempty"`
	// Delegation configures Kerberos delegation for this account (constrained / resource-based). Absent leaves
	// the account's delegation settings unmanaged; present enforces exactly what is listed. Unconstrained
	// delegation (UF_TRUSTED_FOR_DELEGATION) is deliberately NOT exposed — it is a standing invitation to
	// impersonate any user to any service.
	// +optional
	Delegation *DelegationSpec `json:"delegation,omitempty"`
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// DelegationSpec configures Kerberos constrained delegation on an account. The in-DC agent enforces exactly
// the listed state via `samba-tool delegation`.
type DelegationSpec struct {
	// AllowedToDelegateTo are the service principal names this account may delegate to (constrained
	// delegation, S4U2Proxy; attribute msDS-AllowedToDelegateTo), e.g. "cifs/fs.corp.example.org". The list
	// is managed exactly: SPNs not listed are removed. Kerberos-only unless ProtocolTransition is set.
	// +optional
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9._:/@-]+$`
	AllowedToDelegateTo []string `json:"allowedToDelegateTo,omitempty"`
	// ProtocolTransition lets the account use S4U2Self — request a ticket to itself on behalf of any user
	// using any authentication protocol (UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION). Off = Kerberos-only
	// constrained delegation.
	// +optional
	ProtocolTransition bool `json:"protocolTransition,omitempty"`
	// AllowedToActOnBehalfOf are the accounts (by sAMAccountName) allowed to delegate TO this account
	// (resource-based constrained delegation, RBCD; attribute msDS-AllowedToActOnBehalfOfOtherIdentity). The
	// list is managed exactly. RBCD is configured on the RESOURCE, so no privilege on the front-end is needed.
	// +optional
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9._$-]+$`
	AllowedToActOnBehalfOf []string `json:"allowedToActOnBehalfOf,omitempty"`
}

// UserKeytab requests export of a service account's keytab to a Secret.
type UserKeytab struct {
	// SecretName is the Secret the keytab is written to (key "krb5.keytab"), in the account's namespace.
	// +kubebuilder:validation:MinLength=1
	SecretName string `json:"secretName"`
}

// SambaUserStatus is the observed state of a SambaUser.
type SambaUserStatus struct {
	DirectoryStatus `json:",inline"`
	// PasswordHash is a keyed fingerprint (HMAC-SHA256, key kept on the DC volume) of the password last applied.
	// It is never the password and cannot be checked offline without the DC volume.
	// +optional
	PasswordHash string `json:"passwordHash,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=su
// +kubebuilder:printcolumn:name="Account",type=string,JSONPath=`.spec.sAMAccountName`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="DN",type=string,JSONPath=`.status.dn`

// SambaUser is a user or service account of a Managed domain.
type SambaUser struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaUserSpec   `json:"spec"`
	Status            SambaUserStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaUserList contains a list of SambaUser.
type SambaUserList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaUser `json:"items"`
}

// ---------------------------------------------------------------- SambaGroup

// GroupScope of an AD group.
// +kubebuilder:validation:Enum=Global;DomainLocal;Universal
type GroupScope string

// GroupMember references a SambaUser or a SambaGroup of the same namespace and domain.
type GroupMember struct {
	// +kubebuilder:validation:Enum=SambaUser;SambaGroup
	Kind string `json:"kind"`
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// SambaGroupSpec defines a security group and its members. The member list is enforced.
type SambaGroupSpec struct {
	DomainRef LocalRef `json:"domainRef"`
	// Name (sAMAccountName) of the group. Immutable.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="name is immutable"
	Name string `json:"name"`
	// +kubebuilder:default=Global
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="scope is immutable"
	// +optional
	Scope GroupScope `json:"scope,omitempty"`
	// +optional
	OURef *LocalRef `json:"ouRef,omitempty"`
	// +optional
	Description *string `json:"description,omitempty"`
	// Members of the group; members added by hand are removed.
	// +optional
	Members []GroupMember `json:"members,omitempty"`
	// MemberOf lists built-in groups this group becomes a member of (e.g. "Domain Admins"). Each must be in
	// the domain's spec.directory.allowedBuiltinGroups allowlist, else the group is not Ready
	// (BuiltinGroupNotAllowed). The operator manages ONLY this group's membership in the built-in — never the
	// built-in's other members or ACLs. The sanctioned, declarative way to delegate admin.
	// +optional
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`
	MemberOf []string `json:"memberOf,omitempty"`
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sg
// +kubebuilder:printcolumn:name="Group",type=string,JSONPath=`.spec.name`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="DN",type=string,JSONPath=`.status.dn`

// SambaGroup is a security group of a Managed domain.
type SambaGroup struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaGroupSpec  `json:"spec"`
	Status            DirectoryStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaGroupList contains a list of SambaGroup.
type SambaGroupList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaGroup `json:"items"`
}

// ---------------------------------------------------------------- SambaDNSRecord

// DNSRecordType is a record type managed in the AD zone. PTR is for reverse zones (see spec.zone).
// +kubebuilder:validation:Enum=A;AAAA;CNAME;SRV;TXT;PTR
type DNSRecordType string

// SambaDNSRecordSpec defines records of one name and type in the AD zone.
type SambaDNSRecordSpec struct {
	DomainRef LocalRef `json:"domainRef"`
	// Name relative to the zone (www for www.<zone>). Immutable.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,252})$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="name is immutable"
	Name string `json:"name"`
	// Zone is the DNS zone the records live in. Absent = the domain's forward AD zone. Set it to place records
	// in another managed zone — e.g. a reverse zone "10.in-addr.arpa" for PTR records (the name is then the
	// final octet(s), e.g. "5" for 10.0.0.5). The zone must already exist — create it with SambaDNSZone.
	// Immutable.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="zone is immutable"
	// +optional
	Zone string `json:"zone,omitempty"`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="type is immutable"
	Type DNSRecordType `json:"type"`
	// Data of each record, in samba-tool syntax: an address, a host name, "target port priority weight" for SRV,
	// a text for TXT.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	Data []string `json:"data"`
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// SambaDNSRecordStatus is the observed state of a SambaDNSRecord.
type SambaDNSRecordStatus struct {
	// Applied lists the record data this resource created; only these are ever removed.
	// +optional
	Applied []string `json:"applied,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sdns
// +kubebuilder:printcolumn:name="Name",type=string,JSONPath=`.spec.name`
// +kubebuilder:printcolumn:name="Type",type=string,JSONPath=`.spec.type`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// SambaDNSRecord is a record of the AD zone of a Managed domain.
type SambaDNSRecord struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaDNSRecordSpec   `json:"spec"`
	Status            SambaDNSRecordStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaDNSRecordList contains a list of SambaDNSRecord.
type SambaDNSRecordList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaDNSRecord `json:"items"`
}

// ---------------------------------------------------------------- SambaDNSZone

// SambaDNSZoneSpec defines a DNS zone served by the domain's AD DNS — a forward zone, or a reverse zone
// (`<octets>.in-addr.arpa` for IPv4, `<nibbles>.ip6.arpa` for IPv6). A reverse zone is what makes PTR
// records (and so reverse resolution) possible.
type SambaDNSZoneSpec struct {
	DomainRef LocalRef `json:"domainRef"`
	// Zone is the FQDN of the zone, e.g. "0.10.in-addr.arpa" (reverse) or "lab.example.org" (forward).
	// Immutable.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="zone is immutable"
	Zone string `json:"zone"`
	// DeletionPolicy decides the zone's fate when this resource is deleted. Orphan (default) leaves the zone
	// and its records in place; Delete removes the zone AND every record it holds.
	// +kubebuilder:default=Orphan
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sdnszone
// +kubebuilder:printcolumn:name="Zone",type=string,JSONPath=`.spec.zone`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// SambaDNSZone is a DNS zone (forward or reverse) of a Managed domain's AD DNS.
type SambaDNSZone struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaDNSZoneSpec `json:"spec"`
	Status            DirectoryStatus  `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaDNSZoneList contains a list of SambaDNSZone.
type SambaDNSZoneList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaDNSZone `json:"items"`
}

func init() {
	registerTypes(
		&SambaOrganizationalUnit{}, &SambaOrganizationalUnitList{},
		&SambaUser{}, &SambaUserList{},
		&SambaGroup{}, &SambaGroupList{},
		&SambaDNSRecord{}, &SambaDNSRecordList{},
		&SambaDNSZone{}, &SambaDNSZoneList{},
	)
}
