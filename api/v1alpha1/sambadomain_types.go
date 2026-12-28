/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Condition types of a SambaDomain.
const (
	// ConditionProvisioned is true once the domain exists on the first DC's volume.
	ConditionProvisioned = "Provisioned"
	// ConditionReady is true when every DC is ready to serve clients.
	ConditionReady = "Ready"
	// ConditionDataLoss is true when the volume of the last DC disappeared after provisioning.
	// The operator then never reprovisions: an explicit restore is required.
	ConditionDataLoss = "DataLoss"
	// ConditionSecurityProfileWeakened is true when spec.security.overrides contradicts the Hardened profile.
	ConditionSecurityProfileWeakened = "SecurityProfileWeakened"
	// ConditionRaisingFunctionalLevel is true while the domain is being raised toward spec.functionalLevel
	// (DCs roll to claim the target, then the schema master raises). Destructive reconciles — eviction and
	// graceful scale-down — are paused while it holds, so no DC is removed mid-raise.
	ConditionRaisingFunctionalLevel = "RaisingFunctionalLevel"
	// ConditionDNSRegistered reports whether every DC's own DNS records resolve the way clients need (its A
	// on the registered address, the realm's _ldap._tcp SRV naming it). It is separate from Ready on purpose:
	// a DNS registration problem must be visible without taking an otherwise-serving DC out of the Service.
	// True once all DCs resolve; False (reason DNSRegistrationFailed) on a sustained failure; Unknown
	// (reason DNSChecking) in the grace window right after a DC starts.
	ConditionDNSRegistered = "DNSRegistered"
	// ConditionFSMORolesConverged reports whether every FSMO role sits on the DC the plan (spec.dcs) assigns
	// it. It is separate from Ready on purpose — a role mid-move does not stop the DCs serving. True once no
	// role is in flight; False (reason Converging) while a graceful transfer is still moving roles to their
	// planned holders; False (reason TransferBlocked) once a role has stayed in flight past a grace window,
	// which means its current holder is unreachable or gone (a partitioned DC, or a migration source that was
	// removed before the transfer finished). The operator keeps retrying the graceful transfer but never
	// seizes a possibly-live holder; a permanently-gone holder needs an explicit decommission.
	ConditionFSMORolesConverged = "FSMORolesConverged"
	// ConditionPKIAnchorsPending is True when the domain's trusted-CA set changed but the DC KDCs have not
	// all reloaded it yet (a roll is in progress or blocked). It makes the directory/KDC gap visible (S-10 D).
	ConditionPKIAnchorsPending = "PKIAnchorsPending"
	// ConditionKDCCertificate reports the health of the PKINIT KDC-certificate enrollment when
	// spec.pkinit.caIssuance is set: True once a DC's enroller init container has signed the cert, False
	// (reason EnrollmentFailing, with the enroller's error) while it is crash-looping — so a bad caIssuance,
	// which otherwise only shows as the DC stuck in Init, is visible on the SambaDomain itself.
	ConditionKDCCertificate = "KDCCertificate"
	// ConditionHibernated is True while spec.hibernated is set: the DC pods are deleted to free CPU and RAM
	// while every PVC, Service and certificate is kept. Clearing spec.hibernated recreates the pods on their
	// existing volumes, so the domain resumes from its state (sysvol, directory database) without a restore.
	ConditionHibernated = "Hibernated"
)

// ReclaimPolicy tells what happens to a DC volume when the DC or the domain is deleted.
// +kubebuilder:validation:Enum=Retain;Delete
type ReclaimPolicy string

const (
	ReclaimRetain ReclaimPolicy = "Retain"
	ReclaimDelete ReclaimPolicy = "Delete"
)

// DCAddressing selects how each DC is exposed, and therefore which address it registers in the AD zone.
// +kubebuilder:validation:Enum=LoadBalancer;ClusterIP
type DCAddressing string

const (
	AddressingLoadBalancer DCAddressing = "LoadBalancer"
	AddressingClusterIP    DCAddressing = "ClusterIP"
)

// DCSet is a named group of one or more identical domain controllers. Pods, PVCs, Services and Certificates
// of the set are named <domain>-<name>-<n>.
// +kubebuilder:validation:XValidation:rule="!has(self.readOnly) || !self.readOnly || !has(self.roles) || size(self.roles) == 0",message="a read-only (RODC) DC set cannot pin FSMO roles: an RODC holds none"
type DCSet struct {
	// Name identifies the set and forms the pod names; it must be a DNS label and unique within the domain.
	// Capped at 13 characters because the DC's NetBIOS name is UPPER(name)-<n> and NetBIOS names are at most
	// 15 characters.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=13
	Name string `json:"name"`
	// Count is the number of DCs in the set. A set that pins roles must have count 1 (otherwise which DC of
	// the set would hold the role is ambiguous).
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +optional
	Count int32 `json:"count,omitempty"`
	// Roles pins FSMO roles to this set's DC: schema, naming, pdc, rid, infrastructure (the five classic
	// roles) plus domaindns and forestdns (Samba's two DNS roles). Only valid when count is 1. Any role not
	// pinned on any set is distributed across the DCs automatically (and they all land on the sole DC when
	// there is only one). The operator converges placement with graceful transfers (Managed domains only).
	// +optional
	Roles []string `json:"roles,omitempty"`
	// ReadOnly makes this set's DCs join as Read-Only Domain Controllers (RODC): a filtered, read-only
	// replica holding no FSMO role and accepting no directory writes. For an edge RODC of a REMOTE domain,
	// prefer the dedicated SambaDomainRO resource; this flag is the in-domain mechanism it builds on (and can
	// also be used directly for an RODC inside a managed domain). A read-only set cannot pin Roles, and the
	// domain must keep at least one writable DC (and its provision root is never read-only).
	// +optional
	ReadOnly bool `json:"readOnly,omitempty"`
	// Site places this set's DCs in the named Active Directory site (declare it with a SambaSite). A JOINING
	// DC lands directly in the site (`samba-tool domain join --site`), so clients whose IP falls in one of the
	// site's subnets prefer it (site-aware DC-Locator). The domain's first (provisioned) DC always starts in
	// Default-First-Site-Name regardless. Create the SambaSite before the DC joins.
	// +optional
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`
	Site string `json:"site,omitempty"`
	// Placement controls where the set's DCs run. For count > 1 the operator adds a soft anti-affinity by
	// host (so replicas spread) unless Affinity is set here.
	// +optional
	Placement *Placement `json:"placement,omitempty"`
	// Resources is the DC container's compute resources.
	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`
	// Storage overrides the domain-wide storage for this set (class, size, reclaim policy, PVC annotations —
	// e.g. to select a specific storage pool).
	// +optional
	Storage *StorageSpec `json:"storage,omitempty"`
}

// Placement is the scheduling of a DC set's pods.
type Placement struct {
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
	// +optional
	TopologySpreadConstraints []corev1.TopologySpreadConstraint `json:"topologySpreadConstraints,omitempty"`
	// Networks attaches the set's pods to existing Multus NetworkAttachmentDefinitions (e.g. for a stable
	// address on a corp network). The operator never creates a NAD — it only references one, by name (looked
	// up in the DC's own namespace) or fully qualified as "namespace/name". Each DC gets a secondary
	// interface per entry (its primary CNI, Cilium, is unchanged).
	// +optional
	Networks []string `json:"networks,omitempty"`
}

// Management tells whether the operator may manage directory objects (users, groups, OUs, DNS records).
// +kubebuilder:validation:Enum=Managed;Detached
type Management string

const (
	// ManagementManaged lets SambaUser, SambaGroup, SambaOrganizationalUnit and SambaDNSRecord resources
	// write into the domain (labs, CTFs, fleets managed with GitOps).
	ManagementManaged Management = "Managed"
	// ManagementDetached keeps the operator to the DC lifecycle: no directory write, ever.
	ManagementDetached Management = "Detached"
)

// SecurityProfile selects the baseline smb.conf [global] settings.
// +kubebuilder:validation:Enum=Hardened;Compatible
type SecurityProfile string

const (
	ProfileHardened   SecurityProfile = "Hardened"
	ProfileCompatible SecurityProfile = "Compatible"
)

// StorageSpec describes the volume of each DC.
type StorageSpec struct {
	// StorageClassName of the DC volumes. Use a ReadWriteOnce block class: Samba databases do not support network filesystems.
	// Empty means the cluster default class.
	// +optional
	StorageClassName *string `json:"storageClassName,omitempty"`
	// Size of each DC volume.
	// +kubebuilder:default="2Gi"
	// +optional
	Size resource.Quantity `json:"size,omitempty"`
	// ReclaimPolicy applied to a DC volume when the DC or the domain is deleted.
	// +kubebuilder:default=Retain
	// +optional
	ReclaimPolicy ReclaimPolicy `json:"reclaimPolicy,omitempty"`
	// Annotations added to the PVC, e.g. to select a storage pool on a provisioner that reads them.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// SecretKeyRef points to a key of a Secret in the same namespace.
type SecretKeyRef struct {
	// Name of the Secret.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
	// Key in the Secret.
	// +kubebuilder:default=password
	// +optional
	Key string `json:"key,omitempty"`
}

// IssuerRef points to a cert-manager Issuer or ClusterIssuer.
type IssuerRef struct {
	// Name of the issuer.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
	// Kind of the issuer.
	// +kubebuilder:validation:Enum=Issuer;ClusterIssuer
	// +kubebuilder:default=Issuer
	// +optional
	Kind string `json:"kind,omitempty"`
	// Group of the issuer.
	// +kubebuilder:default=cert-manager.io
	// +optional
	Group string `json:"group,omitempty"`
}

// TLSSpec configures the LDAPS certificate of each DC.
type TLSSpec struct {
	// IssuerRef of the cert-manager issuer that signs the DC certificates.
	IssuerRef IssuerRef `json:"issuerRef"`
}

// DNSSpec configures the DNS server embedded in each DC.
type DNSSpec struct {
	// Forwarders receive every query outside the AD zone. Empty means the cluster DNS. IP addresses only
	// (rendered into named.conf for the bind9 backend); the agent drops any non-IP at render (N-02).
	// +optional
	// +kubebuilder:validation:MaxItems=4
	// +kubebuilder:validation:items:Pattern=`^[0-9A-Fa-f:.]+$`
	Forwarders []string `json:"forwarders,omitempty"`
	// Backend selects the DNS server the DC runs: `internal` (Samba's built-in DNS, the default) or
	// `bind9` (BIND9 with the Samba DLZ module). The internal server only has a single global forwarder;
	// `bind9` adds per-zone conditional forwarding — required to resolve another AD forest's records
	// (e.g. the `_msdcs` locator of a trusted domain) without a forwarding loop. Switching to `bind9`
	// runs `samba_upgradedns --dns-backend=BIND9_DLZ` and serves the AD zone from named; the DC image
	// must carry named and the matching DLZ module.
	// +optional
	// +kubebuilder:default=internal
	// +kubebuilder:validation:Enum=internal;bind9
	Backend DNSBackend `json:"backend,omitempty"`
	// ConditionalForwarders forward a specific zone to specific servers, leaving every other query to the
	// global Forwarders. Used to resolve a trusted forest's zone (its DCs) without a loop. Requires
	// `backend: bind9` (the internal DNS server cannot do per-zone forwarding).
	// +optional
	// +kubebuilder:validation:MaxItems=16
	ConditionalForwarders []ConditionalForwarder `json:"conditionalForwarders,omitempty"`
}

// DNSBackend is the DNS server a DC runs.
// +kubebuilder:validation:Enum=internal;bind9
type DNSBackend string

const (
	// DNSBackendInternal is Samba's built-in DNS server (global forwarder only).
	DNSBackendInternal DNSBackend = "internal"
	// DNSBackendBind9 is BIND9 with the Samba DLZ module (conditional forwarding).
	DNSBackendBind9 DNSBackend = "bind9"
)

// ConditionalForwarder forwards one DNS zone to specific servers.
type ConditionalForwarder struct {
	// Zone is the DNS zone to forward, e.g. the trusted forest's realm "corp.example.org". It is written into
	// named.conf (`zone "…"`), so it is restricted to DNS-name characters — no quote/brace/semicolon/space
	// that could inject a named directive (N-02); the agent re-validates at render.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`
	// +kubebuilder:validation:MaxLength=253
	Zone string `json:"zone"`
	// Servers are the DNS servers (DCs of that zone) that resolve it, in order. IP addresses only (they are
	// rendered into named.conf `forwarders { … }`); the agent drops any non-IP at render.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=4
	// +kubebuilder:validation:items:Pattern=`^[0-9A-Fa-f:.]+$`
	Servers []string `json:"servers"`
}

// ServiceTemplate holds metadata copied verbatim onto DC Services, for example the annotations
// of your LoadBalancer implementation (Cilium, MetalLB, kube-vip...) or of external-dns.
type ServiceTemplate struct {
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
	// LoadBalancerClass of the DC Services, when dcAddressing is LoadBalancer.
	// +optional
	LoadBalancerClass *string `json:"loadBalancerClass,omitempty"`
}

// DCServiceOverride holds metadata for the Service of one DC, merged over dcService.
type DCServiceOverride struct {
	// Ordinal of the DC (0 for <domain>-dc-0).
	// +kubebuilder:validation:Minimum=0
	Ordinal int32 `json:"ordinal"`
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
}

// NetworkSpec configures how DCs are exposed.
type NetworkSpec struct {
	// DCAddressing selects the Service type of each DC. The DC registers this Service address in the AD zone;
	// clients use it as their DNS server.
	// +kubebuilder:default=LoadBalancer
	// +optional
	DCAddressing DCAddressing `json:"dcAddressing,omitempty"`
	// DCService is applied to the Service of every DC.
	// +optional
	DCService ServiceTemplate `json:"dcService,omitempty"`
	// DCServiceOverrides apply to the Service of a single DC, for example to pin its IP.
	// +optional
	// +listType=map
	// +listMapKey=ordinal
	DCServiceOverrides []DCServiceOverride `json:"dcServiceOverrides,omitempty"`
	// DNSService configures the domain-wide DNS Service (the single DNS entry point across all ready DCs).
	// It is always a ClusterIP for in-cluster consumers (pods, VMs); set type LoadBalancer to also expose an
	// external VIP for domain clients, with annotations for the L2/pool exposure.
	// +optional
	DNSService DNSServiceSpec `json:"dnsService,omitempty"`
	// NTPService configures the domain-wide NTP Service (signed MS-SNTP, port 123, across all ready DCs).
	// Same shape as DNSService: a ClusterIP by default for in-cluster consumers (pods, VMs), set type
	// LoadBalancer to also expose an external VIP, with annotations for the L2/pool exposure.
	// +optional
	NTPService NTPServiceSpec `json:"ntpService,omitempty"`
}

// DNSServiceSpec configures the domain-wide DNS Service: a single entry point that load-balances DNS across
// all ready DCs, so a client points one DNS server and keeps resolving when any DC goes down.
type DNSServiceSpec struct {
	// Type is the Service type. ClusterIP (default) serves in-cluster consumers (pods, VMs). LoadBalancer
	// also exposes an external VIP for domain clients — a LoadBalancer Service keeps a ClusterIP too, so
	// internal consumers are not disrupted.
	// +kubebuilder:validation:Enum=ClusterIP;LoadBalancer
	// +kubebuilder:default=ClusterIP
	// +optional
	Type corev1.ServiceType `json:"type,omitempty"`
	// Annotations on the DNS Service — use these for the L2/pool exposure of the LoadBalancer, e.g.
	// metallb.io/address-pool or metallb.io/loadBalancerIPs, or external-dns.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
	// Labels on the DNS Service.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
	// LoadBalancerClass selects the LB implementation when Type is LoadBalancer.
	// +optional
	LoadBalancerClass *string `json:"loadBalancerClass,omitempty"`
}

// NTPServiceSpec configures the domain-wide NTP Service: a single entry point that spreads signed MS-SNTP
// (port 123) across all ready DCs, so a client points one time source and keeps syncing when a DC goes down.
type NTPServiceSpec struct {
	// Type is the Service type. ClusterIP (default) serves in-cluster consumers (pods, VMs). LoadBalancer
	// also exposes an external VIP for domain clients — a LoadBalancer Service keeps a ClusterIP too.
	// +kubebuilder:validation:Enum=ClusterIP;LoadBalancer
	// +kubebuilder:default=ClusterIP
	// +optional
	Type corev1.ServiceType `json:"type,omitempty"`
	// Annotations on the NTP Service — use these for the L2/pool exposure of the LoadBalancer, e.g.
	// metallb.io/address-pool or metallb.io/loadBalancerIPs, or external-dns.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
	// Labels on the NTP Service.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
	// LoadBalancerClass selects the LB implementation when Type is LoadBalancer.
	// +optional
	LoadBalancerClass *string `json:"loadBalancerClass,omitempty"`
}

// SecuritySpec selects the smb.conf security baseline.
type SecuritySpec struct {
	// Profile is the baseline. Hardened enforces SMB 3.1.1, signing and encryption, Kerberos only,
	// strong LDAP auth, no anonymous enumeration and no NetBIOS.
	// +kubebuilder:default=Hardened
	// +optional
	Profile SecurityProfile `json:"profile,omitempty"`
	// Overrides are explicit smb.conf [global] parameters applied over the profile. Any override that
	// contradicts Hardened raises the SecurityProfileWeakened condition.
	// +optional
	Overrides map[string]string `json:"overrides,omitempty"`
	// Kerberos pins the KDC ticket policy (TGT / service / renewal lifetimes). Absent = Samba defaults
	// (10h TGT, 24h renewal). This completes the "default domain policy" ticket side next to PasswordPolicy.
	// +optional
	Kerberos *KerberosPolicy `json:"kerberos,omitempty"`
}

// KerberosPolicy pins the DC KDC ticket lifetimes, written to smb.conf as the kdc: parameters (all in hours).
// NOTE: a GPO-defined Kerberos Policy on the domain would override these (we set no such GPO). An unset field
// (0) leaves Samba's default.
type KerberosPolicy struct {
	// TicketLifetimeHours caps a user TGT's lifetime (kdc:user ticket lifetime). 0 = Samba default (10h).
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=24
	// +optional
	TicketLifetimeHours int `json:"ticketLifetimeHours,omitempty"`
	// ServiceTicketLifetimeHours caps a service ticket's lifetime (kdc:service ticket lifetime). 0 = default.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=24
	// +optional
	ServiceTicketLifetimeHours int `json:"serviceTicketLifetimeHours,omitempty"`
	// RenewalLifetimeHours caps how long a TGT may be renewed, in hours (kdc:renewal lifetime). 0 = default.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=2160
	// +optional
	RenewalLifetimeHours int `json:"renewalLifetimeHours,omitempty"`
}

// PasswordPolicySpec is the domain-wide default password and lockout policy, applied with
// `samba-tool domain passwordsettings`. Every field is a pointer: an unset field is left at Samba's current
// value, so you set only what you want to pin. Ages and durations are in the units samba-tool uses (days for
// password ages, minutes for lockout windows).
type PasswordPolicySpec struct {
	// MinLength is the minimum password length in characters (samba-tool --min-pwd-length).
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=255
	// +optional
	MinLength *int32 `json:"minLength,omitempty"`
	// Complexity requires passwords to meet AD complexity rules (--complexity on/off).
	// +optional
	Complexity *bool `json:"complexity,omitempty"`
	// HistoryLength is how many previous passwords are remembered and cannot be reused (--history-length).
	// +kubebuilder:validation:Minimum=0
	// +optional
	HistoryLength *int32 `json:"historyLength,omitempty"`
	// MinAgeDays is the minimum age, in days, before a password may be changed again (--min-pwd-age).
	// +kubebuilder:validation:Minimum=0
	// +optional
	MinAgeDays *int32 `json:"minAgeDays,omitempty"`
	// MaxAgeDays is the maximum age, in days, before a password must be changed; 0 means it never expires
	// (--max-pwd-age).
	// +kubebuilder:validation:Minimum=0
	// +optional
	MaxAgeDays *int32 `json:"maxAgeDays,omitempty"`
	// LockoutThreshold is the number of failed logons before the account is locked; 0 disables lockout
	// (--account-lockout-threshold).
	// +kubebuilder:validation:Minimum=0
	// +optional
	LockoutThreshold *int32 `json:"lockoutThreshold,omitempty"`
	// LockoutDurationMinutes is how long, in minutes, a locked account stays locked
	// (--account-lockout-duration).
	// +kubebuilder:validation:Minimum=0
	// +optional
	LockoutDurationMinutes *int32 `json:"lockoutDurationMinutes,omitempty"`
	// LockoutResetMinutes is the window, in minutes, after which the failed-logon counter resets
	// (--reset-account-lockout-after).
	// +kubebuilder:validation:Minimum=0
	// +optional
	LockoutResetMinutes *int32 `json:"lockoutResetMinutes,omitempty"`
}

// SchedulingSpec constrains where DC pods run.
type SchedulingSpec struct {
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
	// +optional
	PriorityClassName string `json:"priorityClassName,omitempty"`
	// RuntimeClassName selects the container runtime for the pod — e.g. a Kata Containers RuntimeClass for
	// VM-level isolation of a DC or file server. Unset uses the cluster's default runtime.
	// +optional
	RuntimeClassName *string `json:"runtimeClassName,omitempty"`
}

// SambaDomainSpec defines the desired state of an AD domain and its DCs.
// PKINITSpec enables certificate logon on the domain's DC(s).
type PKINITSpec struct {
	// Enabled turns on PKINIT (KDC certificate forged by the agent, client-CA trust from NTAuth).
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// EKUChecking controls the MIT KDC's pkinit_eku_checking: which Extended Key Usage a client certificate
	// must carry (S-10). "none" (default, kept for existing domains) trusts any certificate from a published
	// CA that bears a UPN — permissive. "scLogin" requires the Microsoft Smart Card Logon EKU (the logon
	// template); "kpClientAuth" requires id-pkinit-KPClientAuth. Tightening this refuses every certificate
	// that lacks the required EKU at once, so flip it only once the logon template is issued ().
	// +optional
	// +kubebuilder:validation:Enum=none;scLogin;kpClientAuth
	EKUChecking string `json:"ekuChecking,omitempty"`
	// CAIssuance, when set, enrolls the KDC's PKINIT certificate from an OpenBao PKI (the CA published in
	// NTAuth) instead of self-signing it. Real PKINIT clients (Windows, MIT) reject a self-signed KDC
	// certificate because it does not chain to a trusted (NTAuth) CA, so this is required for interoperability.
	// A one-shot init container in the DC pod signs the KDC certificate via the CEL role and writes it to the
	// data volume (the operator never reads the token: kubelet mounts it); the agent consumes
	// it. When unset, the agent self-signs (development only).
	// +optional
	CAIssuance *PKINITCAIssuance `json:"caIssuance,omitempty"`
}

// PKINITCAIssuance points the KDC-certificate enroller at the OpenBao PKI that holds the NTAuth CA.
type PKINITCAIssuance struct {
	// Address is the OpenBao base URL. It must be resolvable by the DC pod, which runs with dnsPolicy None and
	// an AD-zone search domain — so use a fully-qualified name, e.g.
	// http://openbao-internal.openbao.svc.cluster.local:8200, not the short .svc form a normal pod resolves.
	// +kubebuilder:validation:MinLength=1
	Address string `json:"address"`
	// Mount is the PKI mount path holding the NTAuth CA, e.g. "pki-samba-poc".
	// +kubebuilder:validation:MinLength=1
	Mount string `json:"mount"`
	// Role is the CEL sign role that issues KDC certificates (EKU serverAuth + id-pkinit-KPKdc, SAN dNSName +
	// id-pkinit-san), e.g. "kdc".
	// +kubebuilder:validation:MinLength=1
	Role string `json:"role"`
	// TokenSecretRef holds a token allowed to sign on <mount>/cel/sign/<role>. kubelet mounts it into the
	// enroller init container; the operator never reads it. It is not an AD credential.
	TokenSecretRef SecretKeyRef `json:"tokenSecretRef"`
	// CRLIssuers lists the OpenBao issuer refs whose CRLs the KDC must check at PKINIT (pkinit_revoke): the
	// issuers that sign CLIENT logon certificates — i.e. the CAs published in NTAuth. With a dedicated logon
	// issuer (SambaCertEnrollment logon template issuerRef), a revoked logon cert lands in THAT issuer's CRL,
	// not the default one, so set this to those issuer refs (e.g. ["logon"]) for revocation to take effect at
	// the KDC. Empty = only the mount's default issuer CRL. The enroller init bundles their CRLs into a local
	// file the agent points pkinit_revoke at; if the fetch fails the DC omits pkinit_revoke (fail-open on CRL
	// distribution, so an outage never locks out all certificate logons). See audit/CES-HARDENING-PLAN.md.
	// +optional
	CRLIssuers []string `json:"crlIssuers,omitempty"`
}

// +kubebuilder:validation:XValidation:rule="!(has(self.restore) && has(self.joinExisting))",message="set at most one of spec.restore or spec.joinExisting"
// +kubebuilder:validation:XValidation:rule="!has(self.joinExisting) || self.realm == self.joinExisting.realm",message="spec.realm must equal spec.joinExisting.realm (this SambaDomain is the joined forest)"
type SambaDomainSpec struct {
	// Realm of the domain, upper case, for example AD.EXAMPLE.ORG. Immutable.
	// The AD DNS zone is the lower case realm.
	// +kubebuilder:validation:Pattern=`^[A-Z0-9]([A-Z0-9-]{0,61}[A-Z0-9])?(\.[A-Z0-9]([A-Z0-9-]{0,61}[A-Z0-9])?)+$`
	// +kubebuilder:validation:MaxLength=200
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="realm is immutable"
	Realm string `json:"realm"`
	// NetbiosName of the domain, upper case, at most 15 characters. Immutable.
	// +kubebuilder:validation:Pattern=`^[A-Z][A-Z0-9-]{0,14}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="netbiosName is immutable"
	NetbiosName string `json:"netbiosName"`
	// Management is Detached (default: DC lifecycle only, no directory write) or Managed (directory objects
	// are declared as Kubernetes resources). It can only go from Managed to Detached, never back.
	// +kubebuilder:default=Detached
	// +kubebuilder:validation:XValidation:rule="self == oldSelf || (oldSelf == 'Managed' && self == 'Detached')",message="management can only change from Managed to Detached"
	// +optional
	Management Management `json:"management,omitempty"`
	// Hibernation frees the domain's compute while keeping all of its state (as in CloudNativePG). When true,
	// the operator deletes every DC pod but keeps each DC's PVC, Service and certificate; the domain stops
	// serving but nothing is lost. Clearing it (false) recreates each pod on its existing volume, so the domain
	// resumes from its sysvol and directory database without a restore. It is all-or-nothing for the whole
	// domain — every DC goes down together, never a mix of up and down DCs — because FSMO roles and replication
	// make a partial hibernation unsafe. Member resources (SambaFileServer, SambaRadius, …) are separate
	// objects and are not touched by this field.
	// +optional
	Hibernation bool `json:"hibernation,omitempty"`
	// DCs declares the domain controllers as named sets. Each set is one or more identical DCs with their own
	// placement, resources and storage; pods are named <domain>-<set>-<n>. The first DC of the first set is
	// the provision root; the others join one at a time (V6 multi-DC). An empty list means a single default
	// DC. The total number of DCs across all sets is capped at 7.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:XValidation:rule="size(self) == 0 || self.exists(s, !has(s.readOnly) || !s.readOnly)",message="the domain must keep at least one writable DC set (not all read-only/RODC)"
	// +kubebuilder:validation:XValidation:rule="size(self) == 0 || !has(self[0].readOnly) || !self[0].readOnly",message="the first DC set is the provision root and cannot be read-only (RODC)"
	DCs []DCSet `json:"dcs,omitempty"`
	// Image of the DC container, pinned by digest. Empty means the image the operator was built with.
	// +optional
	Image string `json:"image,omitempty"`
	// Storage of each DC.
	// +optional
	Storage StorageSpec `json:"storage,omitempty"`
	// AdminPasswordSecretRef holds the Administrator password. When absent, the operator generates
	// a Secret named <domain>-admin.
	// +optional
	AdminPasswordSecretRef *SecretKeyRef `json:"adminPasswordSecretRef,omitempty"`
	// TLS configures the LDAPS certificates.
	TLS TLSSpec `json:"tls"`
	// DNS configures the DNS server embedded in each DC.
	// +optional
	DNS DNSSpec `json:"dns,omitempty"`
	// Network configures how DCs are exposed.
	// +optional
	Network NetworkSpec `json:"network,omitempty"`
	// Security selects the smb.conf security baseline.
	// +optional
	Security SecuritySpec `json:"security,omitempty"`
	// PasswordPolicy sets the domain's default password and lockout policy (samba-tool domain
	// passwordsettings). Managed domains only; each field is applied only when set, leaving the others at
	// Samba's current values. For per-user/group fine-grained policies, see SambaPasswordPolicy (PSO).
	// +optional
	PasswordPolicy *PasswordPolicySpec `json:"passwordPolicy,omitempty"`
	// FunctionalLevel is the Active Directory functional level the domain runs at. On creation the operator
	// provisions at the nearest level `samba-tool domain provision` supports (2008_R2 or 2016) and, if the
	// target is higher, RAISES the live domain to it (schemaupgrade + functionalprep + level raise on the
	// schema master) once every DC claims the target. It may only be **raised**: AD cannot lower a functional
	// level, so a smaller value is rejected by the reconciler. Empty keeps samba-tool's default (2008_R2).
	// +kubebuilder:validation:Enum="2008_R2";"2012";"2012_R2";"2016"
	// +optional
	FunctionalLevel string `json:"functionalLevel,omitempty"`
	// Directory holds the guardrails of directory objects, used when management is Managed.
	// +optional
	Directory DirectoryPolicy `json:"directory,omitempty"`
	// Restore, when set on creation, restores the first DC from a backup instead of provisioning a fresh
	// domain. Immutable; ignored once the domain is provisioned.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="restore is immutable"
	// +optional
	Restore *RestoreSpec `json:"restore,omitempty"`
	// JoinExisting, when set on creation, makes the provision-root DC JOIN an existing read-write forest (a
	// Windows AD, or another cnds domain) as a writable DC, instead of provisioning a fresh domain — the
	// migration path. The operator's normal FSMO convergence then transfers the roles from the existing DCs
	// onto the cnds DC(s) per spec.dcs, so the source DCs can be decommissioned. spec.realm must equal
	// the source realm (this SambaDomain *is* the joined forest). The join credentials come from
	// source.joinSecretRef (keys username/password). Immutable; ignored once provisioned/joined. Mutually
	// exclusive with restore.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="joinExisting is immutable"
	// +optional
	JoinExisting *TakeoverSpec `json:"joinExisting,omitempty"`
	// PKINIT enables certificate logon (PKINIT) on the DC: the agent forges a KDC certificate and trusts
	// the CAs published via SambaTrustedCA. Client certificates stay issued by an external CA.
	// +optional
	PKINIT *PKINITSpec `json:"pkinit,omitempty"`
	// Scheduling constrains where DC pods run.
	// +optional
	Scheduling SchedulingSpec `json:"scheduling,omitempty"`
	// Resources of the DC container.
	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`
}

// DomainControllerStatus is the observed state of one DC.
type DomainControllerStatus struct {
	// Name of the DC pod (the Kubernetes view, e.g. corp-dc-0).
	Name string `json:"name"`
	// Hostname of the DC in the AD zone: its dNSHostName (e.g. dc-0.corp.example.org).
	Hostname string `json:"hostname"`
	// NetbiosName is the DC's NetBIOS computer name (e.g. DC-0). With Name (the Pod) and Hostname (the
	// dNSHostName) it maps the Kubernetes view of a DC to its Active Directory identity, and ties the
	// FSMORoles below to the Pod that holds them — no exec into a DC required.
	// +optional
	NetbiosName string `json:"netbiosName,omitempty"`
	// Ready is true when the DC serves clients.
	Ready bool `json:"ready"`
	// Provisioned is true once the DC has provisioned or joined the domain. It is sticky (never cleared), so
	// a transient not-ready DC is reintegrated rather than treated as a fresh join, and a lost volume is
	// detected as data loss.
	// +optional
	Provisioned bool `json:"provisioned,omitempty"`
	// Address registered by the DC in the AD zone.
	// +optional
	Address string `json:"address,omitempty"`
	// FSMORoles held by the DC.
	// +optional
	FSMORoles []string `json:"fsmoRoles,omitempty"`
	// Reachable is true when the operator reached the DC's agent and its Samba is running. It is the
	// in-cluster liveness the Health aggregate is built from (together with readiness).
	// +optional
	Reachable bool `json:"reachable,omitempty"`
}

// FSMORoleMove is an FSMO role mid-transfer between two DCs. A role is in flight only transiently, while the
// move replicates: during that window the per-DC views disagree, so the role is reported here rather than
// duplicated across two DomainControllerStatus.fsmoRoles. Together, domainControllers[].fsmoRoles (settled)
// and rolesInFlight (moving) always cover the seven FSMO roles exactly once.
type FSMORoleMove struct {
	// Role being moved (schema, naming, pdc, rid, infrastructure, domaindns, forestdns).
	Role string `json:"role"`
	// PreviousHolder is the DC that still reports owning the role (empty if none does yet).
	// +optional
	PreviousHolder string `json:"previousHolder,omitempty"`
	// NextHolder is the DC the role is moving to (the planned owner).
	NextHolder string `json:"nextHolder"`
}

// DNSStatus tells clients how to reach the AD zone.
type DNSStatus struct {
	// Nameservers to use as DNS servers (pod dnsConfig, workstation DNS settings).
	// +optional
	Nameservers []string `json:"nameservers,omitempty"`
	// CoreDNSStub is a conditional forwarding block you may add yourself to a CoreDNS. The operator never applies it.
	// +optional
	CoreDNSStub string `json:"coreDNSStub,omitempty"`
}

// SambaDomainStatus defines the observed state of SambaDomain.
// UnmanagedGPO describes a group policy present in the directory but owned by no SambaGroupPolicy, with what a
// console needs to adopt it losslessly (gpo-ou-findings #3).
type UnmanagedGPO struct {
	// GUID of the group policy container ({UPPER-HEX}).
	GUID string `json:"guid"`
	// DisplayName of the GPO.
	// +optional
	DisplayName string `json:"displayName,omitempty"`
	// Links are the DNs of the containers (OUs / domain root) this GPO is currently linked to.
	// +optional
	Links []string `json:"links,omitempty"`
	// Registry is the GPO's Registry.pol decoded to policy.json (the format SambaGroupPolicy.spec.registry
	// takes). Empty when the GPO carries no registry settings.
	// +optional
	Registry string `json:"registry,omitempty"`
	// OtherExtensions lists the non-Registry client-side extension GUIDs the GPO carries (preferences,
	// scripts, security settings…). cnds reproduces ONLY the Registry CSE, so these are flagged as NOT
	// imported — an admin must recreate them by other means.
	// +optional
	OtherExtensions []string `json:"otherExtensions,omitempty"`
}

type SambaDomainStatus struct {
	// ObservedGeneration is the generation last reconciled.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// DomainSID is set once, at provisioning, and never changes.
	// +optional
	DomainSID string `json:"domainSID,omitempty"`
	// AppliedPKIAnchorsRevision is the trusted-CA-set fingerprint the DC pods currently carry (S-10 D). The
	// operator advances it to the live set only while the domain is Ready, so a CA Secret that flaps does not
	// restart the DCs on every change: intermediate values are coalesced and applied once the roll converges.
	// +optional
	AppliedPKIAnchorsRevision string `json:"appliedPKIAnchorsRevision,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// FunctionalLevel is the domain's current AD functional level, read from the live directory. It rises
	// toward spec.functionalLevel once all DCs have rolled to claim the target.
	// +optional
	FunctionalLevel string `json:"functionalLevel,omitempty"`
	// +optional
	DomainControllers []DomainControllerStatus `json:"domainControllers,omitempty"`
	// RolesInFlight lists FSMO roles currently moving between DCs (transiently, while the transfer replicates).
	// A role here is deliberately absent from every domainControllers[].fsmoRoles, so the settled roles never
	// show a duplicate; settled + in-flight always account for the seven roles exactly once.
	// +optional
	RolesInFlight []FSMORoleMove `json:"rolesInFlight,omitempty"`
	// UnmanagedGPOs lists the group policies present in the directory but owned by no SambaGroupPolicy, as
	// "displayName {GUID}" (gpo-ou-findings #3). The machine-readable form of the GPOUnmanaged condition — a
	// console reads this list, not the condition's prose. Reported by the PDC holder; never auto-removed.
	// +optional
	UnmanagedGPOs []string `json:"unmanagedGPOs,omitempty"`
	// UnmanagedGPODetails carries, per unmanaged GPO, what is needed to adopt it WITHOUT loss: its container
	// links, its decoded Registry.pol as policy.json, and the non-Registry client-side extensions cnds
	// does not reproduce. A console pre-fills the adopting SambaGroupPolicy (links + a policy.json ConfigMap)
	// from this before setting spec.adoptGUID. Reported by the PDC holder (gpo-ou-findings #3, plugin request).
	// +optional
	UnmanagedGPODetails []UnmanagedGPO `json:"unmanagedGPODetails,omitempty"`
	// JoinInfraReady is true when the PDC holder's agent reports the dedicated join infrastructure present
	// (the join account, its ACL and the <domain>-join Secret — S-08). The file-server controller waits for
	// it before creating a member pod on a Managed domain, so the pod never mounts an absent join Secret.
	// +optional
	JoinInfraReady bool `json:"joinInfraReady,omitempty"`
	// JoinAccountPath is the `net ads join createcomputer=` path the agent actually built (reported, not
	// recomputed), e.g. "cnds/machines".
	// +optional
	JoinAccountPath string `json:"joinAccountPath,omitempty"`
	// +optional
	DNS DNSStatus `json:"dns,omitempty"`
	// Health is the domain's in-cluster health, computed by the operator from each DC's agent (reachability,
	// DRS replication, FSMO), never from a client's vantage: OK (all DCs serving and replicating), Degraded
	// (some DC down but the domain still serves), Critical (no serving DC, or data loss).
	// +kubebuilder:validation:Enum=OK;Degraded;Critical;Unknown;Hibernated
	// +optional
	Health DomainHealth `json:"health,omitempty"`
	// HealthMessage explains a non-OK Health (which DCs are unreachable or not replicating).
	// +optional
	HealthMessage string `json:"healthMessage,omitempty"`
}

// DomainHealth is the aggregate in-cluster health of a domain.
type DomainHealth string

const (
	HealthOK       DomainHealth = "OK"
	HealthDegraded DomainHealth = "Degraded"
	HealthCritical DomainHealth = "Critical"
	HealthUnknown  DomainHealth = "Unknown"
	// HealthHibernated is set while spec.hibernation holds: the domain has no running DC by design, state is
	// preserved. It is a parked state, not a fault — consumers should not treat it as an anomaly.
	HealthHibernated DomainHealth = "Hibernated"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sd
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 13",message="metadata.name must be at most 13 characters: it prefixes every derived object name (DC, file server, enrollment…) and Service names are capped at 63"
// +kubebuilder:printcolumn:name="Realm",type=string,JSONPath=`.spec.realm`
// +kubebuilder:printcolumn:name="Management",type=string,JSONPath=`.spec.management`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Health",type=string,JSONPath=`.status.health`
// +kubebuilder:printcolumn:name="Address",type=string,JSONPath=`.status.domainControllers[0].address`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SambaDomain is an Active Directory domain served by Samba DCs.
type SambaDomain struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`
	// +required
	Spec SambaDomainSpec `json:"spec"`
	// +optional
	Status SambaDomainStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaDomainList contains a list of SambaDomain.
type SambaDomainList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaDomain `json:"items"`
}

func init() {
	registerTypes(&SambaDomain{}, &SambaDomainList{})
}

// Eviction annotations (V6): a human permanently evicts a dead DC by setting both on the
// SambaDomain. The operator removes the DC's Kubernetes resources; a surviving DC's agent seizes any FSMO
// roles it held and removes its directory metadata. Guarded: the AD/k8s state is only touched when the
// confirm annotation holds EvictConfirmValue — the `--yes-i-really-mean-it` of a destructive op.
const (
	AnnotationEvictDC      = "cnds.dev/evict-dc"      // DC pod name to evict, e.g. corp-dc-2
	AnnotationEvictConfirm = "cnds.dev/evict-confirm" // must equal EvictConfirmValue
	// AnnotationAllowVersionSkip, set to "true", forces a Samba version upgrade the in-pod guard would block
	// (a jump of two or more releases, or a downgrade). Set it only after reading the release notes of every
	// skipped version; remove it once the upgrade is done. The supported path for a big jump is instead to add
	// a DC on the target version and demote the old one.
	AnnotationAllowVersionSkip = "cnds.dev/allow-version-skip"
	AnnotationEvicted          = "cnds.dev/evicted" // set by the agent once AD metadata is removed
	EvictConfirmValue          = "yes-i-really-mean-it"
	// AnnotationEvictManaged marks an eviction request the operator raised itself (a scale-down surplus, or
	// the restore's temporary DC) rather than a human. The operator derives the target from its own reconcile
	// and vouches for it by also listing it in status.domainControllers, so the agent authorises the removal
	// by that status membership instead of the human anti-typo guard (set-declared-in-spec). Its value is the
	// target DC pod name, like AnnotationEvictDC.
	AnnotationEvictManaged = "cnds.dev/evict-managed"

	// AnnotationDecommissionSource decommissions a MIGRATION SOURCE DC — a DC of the joined forest that
	// cnds never managed (the Windows or legacy Samba DC being replaced via spec.joinExisting). Its value
	// is the source server's NetBIOS name (e.g. DC-0), not a cnds pod name: there is no pod for it, so
	// there is no Kubernetes cleanup — only the AD side. A surviving cnds DC seizes any FSMO role the
	// source still holds and runs remove-other-dead-server on it. Guarded: it runs only when the confirm
	// annotation holds DecommissionSourceConfirmValue (the admin asserts the source is PERMANENTLY gone — the
	// operator never seizes a possibly-live holder on its own), and it refuses any name that is one
	// of this domain's own managed DCs (that is eviction) or the acting DC itself. Use it to finish a takeover
	// when the source died or was removed before all FSMO roles transferred (status FSMORolesConverged =
	// TransferBlocked); the normal path is to transfer every role while the source is still up, then retire it.
	AnnotationDecommissionSource        = "cnds.dev/decommission-source-dc"
	AnnotationDecommissionSourceConfirm = "cnds.dev/decommission-source-confirm" // must equal DecommissionSourceConfirmValue
	DecommissionSourceConfirmValue      = "yes-the-source-is-gone"

	// AnnotationJoinWithAdmin, on a SambaFileServer, forces its domain join to use the Administrator
	// credential instead of the delegated join account (S-08). It is an explicit escape hatch for rolling
	// back a joiner-join failure in production without redeploying the operator — not a silent fallback. It
	// is removed once the delegated join is proven.
	AnnotationJoinWithAdmin = "cnds.dev/join-with-admin"
)
