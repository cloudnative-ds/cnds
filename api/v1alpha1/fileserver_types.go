package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Condition types and reasons of a SambaFileServer.
const (
	FileServerConditionReady  = "Ready"
	FileServerConditionJoined = "Joined"
	// FileServerConditionConfigApplied is True when the member has live the config (smb.conf + share ACLs)
	// the operator last published, applied by a hot-reload rather than a pod restart. It is reported apart
	// from Ready so a pending ACL change never drops the pod out of the Service.
	FileServerConditionConfigApplied = "ConfigApplied"

	ReasonJoined            = "Joined"
	ReasonJoining           = "Joining"
	ReasonJoinSecretMissing = "JoinSecretMissing"
	ReasonDomainUnreachable = "DomainUnreachable"
	ReasonConfigApplied     = "ConfigApplied"
	ReasonApplyingConfig    = "ApplyingConfig"
	ReasonConfigError       = "ConfigError"
	FileServerFinalizer     = "cnds.dev/fileserver"
	// FSMachineFinalizer is set by the PDC holder's agent (not the operator) so that deleting a file server
	// also removes the AD machine account it joined, instead of orphaning it (S-08).
	// The operator cannot write the directory, so this cleanup is the agent's.
	FSMachineFinalizer = "cnds.dev/fileserver-machine"
)

// ExternalDomainSpec describes a domain managed outside this operator, joined with provided credentials.
// The file server becomes a member: it holds no directory copy and queries the external DCs for
// authentication and group membership.
type ExternalDomainSpec struct {
	// Realm of the external domain, upper case (CORP.EXAMPLE.ORG).
	// +kubebuilder:validation:Pattern=`^[A-Z0-9]([A-Z0-9-]{0,61}[A-Z0-9])?(\.[A-Z0-9]([A-Z0-9-]{0,61}[A-Z0-9])?)+$`
	Realm string `json:"realm"`
	// NetbiosName (workgroup) of the external domain.
	// +kubebuilder:validation:Pattern=`^[A-Z][A-Z0-9-]{0,14}$`
	NetbiosName string `json:"netbiosName"`
	// DCAddresses are the DNS servers used to discover the domain (the external DCs, or a DNS that serves the
	// AD zone). At least one is required: the realm's SRV records must resolve. For a SambaFileServer /
	// SambaDomainRO member they go into the pod's resolv.conf / join seed. For a SambaTrust they are also wired
	// into the local DC's bind9 as a conditional forward zone for the remote realm (hot-reloaded, no restart),
	// so the trust needs no hand-written SambaDomain.spec.dns.conditionalForwarders entry.
	// IP or hostname only; no shell/injection metacharacters.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9._:-]+$`
	DCAddresses []string `json:"dcAddresses"`
	// JoinSecretRef holds the one-time join credentials. Keys: "username" and "password". The member uses
	// them once to join; afterwards it authenticates with its own machine account. Rotate or delete the
	// Secret after the join.
	//
	// Optional: when a SambaDomainRO targets a cnds-managed source domain co-located in the same
	// namespace, leave it empty — the operator materializes a short-lived Administrator credential for the
	// RODC join window (see the SambaDomainRO docs). It is required for an external (non-cnds) source.
	// +optional
	JoinSecretRef corev1.LocalObjectReference `json:"joinSecretRef,omitempty"`
}

// FSSecuritySpec is the file-server (member) view of the security spec: the smb.conf baseline and overrides.
// It omits the DC-only Kerberos (KDC ticket) policy — a member runs no KDC, so that field was inert here.
type FSSecuritySpec struct {
	// Profile is the baseline. Hardened enforces SMB 3.1.1, signing and encryption, Kerberos only, strong LDAP
	// auth, no anonymous enumeration and no NetBIOS.
	// +kubebuilder:default=Hardened
	// +optional
	Profile SecurityProfile `json:"profile,omitempty"`
	// Overrides are explicit smb.conf [global] parameters applied over the profile. Any override that
	// contradicts Hardened raises the SecurityProfileWeakened condition.
	// +optional
	Overrides map[string]string `json:"overrides,omitempty"`
}

// FSNetworkSpec configures the file server's own Service. It omits the DC-only fields of a DC NetworkSpec
// (the domain-wide DNS and NTP services, and per-DC Service overrides): a member serves neither DNS nor NTP
// and has a single Service, so those were inert here.
type FSNetworkSpec struct {
	// DCAddressing selects the Service type the file server is reached on (LoadBalancer by default).
	// +kubebuilder:default=LoadBalancer
	// +optional
	DCAddressing DCAddressing `json:"dcAddressing,omitempty"`
	// DCService is applied to the file server's Service (labels, annotations, loadBalancerClass).
	// +optional
	DCService ServiceTemplate `json:"dcService,omitempty"`
}

// TakeoverSpec locates the existing read-write forest a provision-root DC JOINS to take it over
// (SambaDomain.spec.joinExisting). Unlike ExternalDomainSpec it carries no netbiosName: the joined forest *is*
// this SambaDomain, so its workgroup comes from spec.netbiosName, not from the source — the field was inert.
type TakeoverSpec struct {
	// Realm of the forest to join, upper case. Must equal the SambaDomain's own spec.realm (this domain *is*
	// the joined forest); a CEL rule on the SambaDomain enforces it.
	// +kubebuilder:validation:Pattern=`^[A-Z0-9]([A-Z0-9-]{0,61}[A-Z0-9])?(\.[A-Z0-9]([A-Z0-9-]{0,61}[A-Z0-9])?)+$`
	Realm string `json:"realm"`
	// DCAddresses are the existing forest's DCs (or a DNS serving its AD zone) the join seeds from. At least
	// one is required: the realm's SRV records must resolve. IP or hostname only; no injection metacharacters.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9._:-]+$`
	DCAddresses []string `json:"dcAddresses"`
	// JoinSecretRef holds the admin credentials (keys "username"/"password") allowed to promote a new DC into
	// the existing forest. Required for a takeover — there is no co-located cnds source to borrow from.
	JoinSecretRef corev1.LocalObjectReference `json:"joinSecretRef"`
}

// GroupRef names an AD group by its sAMAccountName. For a local domain it is the SambaGroup's name; for an
// external domain it is the group as it exists there.
type GroupRef struct {
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// ShareSpec is one SMB share.
type ShareSpec struct {
	// Name of the share (its SMB name) and of its directory.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`
	Name string `json:"name"`
	// Storage of the share's volume.
	// +optional
	Storage StorageSpec `json:"storage,omitempty"`
	// ReadWriteGroups may read and write. ReadOnlyGroups may only read. Everyone else is denied.
	// +optional
	ReadWriteGroups []GroupRef `json:"readWriteGroups,omitempty"`
	// +optional
	ReadOnlyGroups []GroupRef `json:"readOnlyGroups,omitempty"`
}

// SambaFileServerSpec defines an SMB member server and its shares.
type SambaFileServerSpec struct {
	// Hibernation frees this component's compute while keeping its state. When true, the operator scales it to
	// zero replicas (Deployment-backed components) or deletes its pod while keeping its PVC (pod-backed). Clearing
	// it brings the component back. Hibernating a whole domain is spec.hibernation on the SambaDomain.
	// +optional
	Hibernation bool `json:"hibernation,omitempty"`

	// DomainRef joins a SambaDomain managed by this operator in the same namespace.
	// Exactly one of DomainRef or ExternalDomain must be set.
	// +optional
	DomainRef *LocalRef `json:"domainRef,omitempty"`
	// ExternalDomain joins a domain managed elsewhere, with credentials from a Secret.
	// +optional
	ExternalDomain *ExternalDomainSpec `json:"externalDomain,omitempty"`
	// Replicas is the number of file server pods. v0.1 supports a single replica.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1
	// +optional
	Replicas int32 `json:"replicas,omitempty"`
	// Image of the file server container, pinned by digest. Empty means the operator default.
	// +optional
	Image string `json:"image,omitempty"`
	// Shares served by this file server.
	// +kubebuilder:validation:MinItems=1
	// +listType=map
	// +listMapKey=name
	Shares []ShareSpec `json:"shares"`
	// Security selects the smb.conf baseline (Hardened by default).
	// +optional
	Security FSSecuritySpec `json:"security,omitempty"`
	// Network configures the file server Service (annotations/labels for the LoadBalancer, etc.).
	// +optional
	Network FSNetworkSpec `json:"network,omitempty"`
	// Scheduling constrains where the pods run.
	// +optional
	Scheduling SchedulingSpec `json:"scheduling,omitempty"`
	// Resources of the file server container.
	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`
}

// SambaFileServerStatus is the observed state.
type SambaFileServerStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Realm the server is a member of.
	// +optional
	Realm string `json:"realm,omitempty"`
	// Hostname is the server's dNSHostName in the AD zone (e.g. files.corp.example.org): its Active
	// Directory identity, decoupled from the Kubernetes object name.
	// +optional
	Hostname string `json:"hostname,omitempty"`
	// NetbiosName is the server's NetBIOS computer name (e.g. FILES).
	// +optional
	NetbiosName string `json:"netbiosName,omitempty"`
	// Address clients use to reach the file server (its Service address).
	// +optional
	Address string `json:"address,omitempty"`
	// Shares that are served and ready.
	// +optional
	Shares []string `json:"shares,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sfs
// +kubebuilder:validation:XValidation:rule="has(self.spec.domainRef) != has(self.spec.externalDomain)",message="exactly one of spec.domainRef or spec.externalDomain must be set"
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 15",message="name must be at most 15 characters: it is the member's NetBIOS computer name"
// +kubebuilder:printcolumn:name="Realm",type=string,JSONPath=`.status.realm`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Address",type=string,JSONPath=`.status.address`

// SambaFileServer is an SMB file server joined to a domain, local or external.
type SambaFileServer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaFileServerSpec   `json:"spec"`
	Status            SambaFileServerStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaFileServerList contains a list of SambaFileServer.
type SambaFileServerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaFileServer `json:"items"`
}

// DefaultShareSize is used when a share declares no size.
var DefaultShareSize = resource.MustParse("1Gi")

func init() {
	registerTypes(&SambaFileServer{}, &SambaFileServerList{})
}
