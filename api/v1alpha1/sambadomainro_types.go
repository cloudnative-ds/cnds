package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaDomainROSpec declares a Read-Only Domain Controller (RODC) replica of a REMOTE read-write domain —
// typically run in an edge/branch/DMZ cluster against a central writable domain (a cnds SambaDomain in
// another cluster, or a Windows AD). The RODC holds a filtered, read-only copy of the directory; it holds no
// FSMO role, accepts no directory writes (clients are redirected to a writable DC), and caches no account
// secrets by default — secret caching follows the domain's Password Replication Policy (Samba's default
// denies all until an account is added to the Allowed RODC Password Replication Group).
//
// There is no local DomainRef: the writable domain lives elsewhere and is reached over the network, so the
// source is always described like a foreign domain (realm, NetBIOS, DC addresses, join credentials) — the
// same shape as SambaFileServer.ExternalDomainSpec, and it works identically whether the source is cnds or
// Windows. The DC image must carry the RODC join.py Kerberos patch (so the filtered replication binds over
// Kerberos while `ntlm auth = disabled`).
type SambaDomainROSpec struct {
	// Source is the remote read-write domain to replicate from (its realm, NetBIOS name, the read-write DCs
	// reachable from this cluster, and a Secret holding credentials allowed to add an RODC).
	Source ExternalDomainSpec `json:"source"`
	// FunctionalLevel is the Active Directory functional level of the SOURCE domain. Samba refuses to start a
	// DC whose smb.conf 'ad dc functional level' is below the domain's, so the RODC must claim at least the
	// source's level. For a co-located Managed source the operator inherits it from the live SambaDomain and
	// this field is ignored; for an EXTERNAL source (a Windows AD, or a cnds domain in another cluster)
	// the operator cannot introspect the remote domain, so declare its level here. Empty means samba-tool's
	// default (2008_R2) — leave it empty only when the source domain is at that level.
	// +kubebuilder:validation:Enum="2008_R2";"2012";"2012_R2";"2016"
	// +optional
	FunctionalLevel string `json:"functionalLevel,omitempty"`
	// Count is the number of RODCs to run at this site. Pods are named <name>-<n>.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=7
	// +optional
	Count int32 `json:"count,omitempty"`
	// Image of the DC container, pinned by digest or tag. It MUST carry the RODC join.py Kerberos patch
	// (samba-dc:mssntp-rodc or later). Empty means the image the operator was built with.
	// +optional
	Image string `json:"image,omitempty"`
	// TLS is the cert-manager issuer that signs the RODC's LDAPS certificate (served to edge clients).
	TLS TLSSpec `json:"tls"`
	// Addressing selects how each RODC is exposed (and thus the address it registers for itself in the AD
	// zone): LoadBalancer (default, reachable by edge clients) or ClusterIP.
	// +kubebuilder:default=LoadBalancer
	// +optional
	Addressing DCAddressing `json:"addressing,omitempty"`
	// Storage of the RODC database volume (block, RWO).
	// +optional
	Storage StorageSpec `json:"storage,omitempty"`
	// Placement controls where the RODC pods run; for count > 1 a soft anti-affinity by host spreads them.
	// +optional
	Placement *Placement `json:"placement,omitempty"`
	// Resources is the RODC container's compute resources.
	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`
	// Scheduling applies affinity/tolerations to the RODC pods.
	// +optional
	Scheduling SchedulingSpec `json:"scheduling,omitempty"`
	// Hibernation frees this site's compute while keeping its state. When true, the operator deletes the RODC
	// pods and keeps their PVCs, Services and certificates (and drops any materialized join credential);
	// clearing it brings the RODCs back from their volumes, with no rejoin. All-or-nothing for the site.
	// +optional
	Hibernation bool `json:"hibernation,omitempty"`
}

// RODCStatus describes one running RODC replica.
type RODCStatus struct {
	// Name is the pod name of the RODC.
	Name string `json:"name"`
	// NetbiosName is the RODC's NetBIOS computer name (UPPER(name)-<n>).
	// +optional
	NetbiosName string `json:"netbiosName,omitempty"`
	// Address the RODC registers for itself in the AD zone (LB IP or ClusterIP).
	// +optional
	Address string `json:"address,omitempty"`
}

// SambaDomainROStatus is the observed state.
type SambaDomainROStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// SourceRealm echoes the realm this RODC replicates (upper-cased), for display.
	// +optional
	SourceRealm string `json:"sourceRealm,omitempty"`
	// RODCs is the per-replica status.
	// +optional
	RODCs []RODCStatus `json:"rodcs,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sdro
// +kubebuilder:printcolumn:name="Realm",type=string,JSONPath=`.spec.source.realm`
// +kubebuilder:printcolumn:name="RODCs",type=integer,JSONPath=`.spec.count`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SambaDomainRO is a Read-Only Domain Controller replica of a remote read-write domain (edge/branch site).
type SambaDomainRO struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaDomainROSpec   `json:"spec"`
	Status            SambaDomainROStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaDomainROList contains a list of SambaDomainRO.
type SambaDomainROList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaDomainRO `json:"items"`
}

// RODCJoinAnnotationPrefix marks, on a source SambaDomain, that a co-located SambaDomainRO (the annotation
// key's suffix is the RO name) needs a short-lived Administrator credential for its initial RODC join. The
// SambaDomainRO controller sets it while the RODC is unjoined; the source PDC agent materializes the
// per-RODC join Secret from the annotation; the controller removes both once the RODC has joined. It is the
// contract between the controller and the agent — kept here so neither imports the other.
const RODCJoinAnnotationPrefix = "rodc-join.cnds.dev/"

// RODCJoinSecretName is the per-RODC short-lived join Secret (username=Administrator + the source domain's
// admin password) used only while an RODC join is pending.
func RODCJoinSecretName(roName string) string { return roName + "-rodc-join" }

func init() {
	registerTypes(&SambaDomainRO{}, &SambaDomainROList{})
}
