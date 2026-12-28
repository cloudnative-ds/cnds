package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// RegistrySource points to a ConfigMap holding the registry policy entries as JSON (the format of
// `samba-tool gpo load`: a list of {keyname, valuename, class, type, data}).
type RegistrySource struct {
	ConfigMapRef corev1.LocalObjectReference `json:"configMapRef"`
	// Key in the ConfigMap holding the JSON.
	// +kubebuilder:default=policy.json
	// +optional
	Key string `json:"key,omitempty"`
}

// PreferencesSource points to a ConfigMap holding the Group Policy Preferences model as JSON (CNDS's
// compact representation of MS-GPPREF items + their Item-Level Targeting). The agent renders the faithful
// per-type XML (e.g. User\Preferences\Drives\Drives.xml) into SYSVOL and registers the matching Client-Side
// Extension GUIDs — samba-tool cannot author Preferences, so the agent writes them directly.
type PreferencesSource struct {
	ConfigMapRef corev1.LocalObjectReference `json:"configMapRef"`
	// Key in the ConfigMap holding the JSON.
	// +kubebuilder:default=preferences.json
	// +optional
	Key string `json:"key,omitempty"`
}

// GPOLink links the policy to a container.
type GPOLink struct {
	// OURef links the GPO to a SambaOrganizationalUnit of the same domain. Exactly one of OURef, DomainRoot
	// or RootOU must be set.
	// +optional
	OURef *LocalRef `json:"ouRef,omitempty"`
	// DomainRoot links the GPO to the domain root.
	// +optional
	DomainRoot bool `json:"domainRoot,omitempty"`
	// RootOU links the GPO to the domain's managed root OU (spec.directory.rootOU, e.g. OU=cnds): the
	// container CNDS creates for its own objects, which has no SambaOrganizationalUnit of its own so it
	// cannot be named by OURef. A GPO found linked there (common for imported/unmanaged GPOs) is declared this
	// way.
	// +optional
	RootOU bool `json:"rootOU,omitempty"`
}

// SambaGroupPolicySpec defines a Group Policy Object and where it is linked. Applied by the DC agent on a
// Managed domain only.
// SecurityOptions are the machine Security Options cnds renders as typed fields (gpo-ou-findings #4).
// Each field, when set, is written as an explicit REG_DWORD; leave a field nil to not manage it. To revert a
// previously-hardened setting WITHOUT leaving a tattoo, set the field to its non-hardened value (e.g.
// smbSigningClient: false, lmCompatibilityLevel: 3) rather than removing it — that rewrites the value on the
// client. Removing the whole GPO leaves the last value graven (benign for these defaults); see the docs.
type SecurityOptions struct {
	// SMBSigningClient requires the SMB client (workstation) to sign: true writes 1 (hardened), false writes 0.
	// Key: System\CurrentControlSet\Services\LanmanWorkstation\Parameters\RequireSecuritySignature.
	// +optional
	SMBSigningClient *bool `json:"smbSigningClient,omitempty"`
	// SMBSigningServer requires the SMB server to sign: true writes 1 (hardened), false writes 0.
	// Key: System\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature.
	// +optional
	SMBSigningServer *bool `json:"smbSigningServer,omitempty"`
	// LMCompatibilityLevel sets System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel (0–5). 5 = send
	// NTLMv2 only, refuse LM & NTLM (hardened); 3 is the modern Windows default. Set to the default to revert.
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=5
	LMCompatibilityLevel *int32 `json:"lmCompatibilityLevel,omitempty"`
	// OutgoingNTLMTraffic sets System\CurrentControlSet\Control\Lsa\MSV1_0\RestrictSendingNTLMTraffic:
	// 0 = allow (default), 1 = audit, 2 = deny all (hardened). Set to 0 to revert.
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=2
	OutgoingNTLMTraffic *int32 `json:"outgoingNTLMTraffic,omitempty"`
}

type SambaGroupPolicySpec struct {
	DomainRef LocalRef `json:"domainRef"`
	// DisplayName of the GPO. Defaults to metadata.name.
	// +optional
	DisplayName string `json:"displayName,omitempty"`
	// Registry carries the registry-based settings (the passthrough content). Absent means an empty GPO.
	// +optional
	Registry *RegistrySource `json:"registry,omitempty"`
	// Preferences carries Group Policy Preferences (drive maps, printers, … per MS-GPPREF) with per-item
	// Item-Level Targeting, authored by the agent into SYSVOL. Absent means no preferences.
	// +optional
	Preferences *PreferencesSource `json:"preferences,omitempty"`
	// SecurityOptions carries typed machine Security Options (NTLM / SMB signing). These live OUTSIDE the
	// managed Group Policy hive and so "tattoo" (persist on the client after the GPO stops applying). Expressed
	// as typed fields rather than raw registry passthrough precisely so the operator can write an explicit
	// value in every state: setting a field to its non-hardened value actively rewrites that value, which
	// un-tattoos the client (whereas dropping a raw registry entry would leave the last value graven). They are
	// merged with `registry` and rendered Machine-side. See the hardening reference.
	// +optional
	SecurityOptions *SecurityOptions `json:"securityOptions,omitempty"`
	// AdoptGUID brings an EXISTING group policy container under management instead of creating a new one.
	// Set it to the GUID (`{UPPER-HEX}`) of a GPO the operator does not yet own — e.g. one surfaced in
	// SambaDomain.status.unmanagedGPOs (created out of band, or an orphan). On first reconcile the operator
	// takes that GPC as this policy's own (status.guid = adoptGUID) and thereafter reconciles it normally —
	// displayName, registry content, links, version — so the policy becomes GitOps-managed in place, with no
	// duplicate GPC. It is read only while status.guid is empty (the initial adoption); once adopted it has no
	// further effect. Leave empty to create a fresh GPO.
	// +kubebuilder:validation:Pattern=`^\{[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}$`
	// +optional
	AdoptGUID string `json:"adoptGUID,omitempty"`
	// Links attach the GPO to OUs or the domain root. The declared set is enforced.
	// +optional
	Links []GPOLink `json:"links,omitempty"`
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// SambaGroupPolicyStatus is the observed state.
type SambaGroupPolicyStatus struct {
	// GUID of the GPO ({UPPER-HEX}), assigned at creation and never changed.
	// +optional
	GUID string `json:"guid,omitempty"`
	// DN of the groupPolicyContainer.
	// +optional
	DN string `json:"dn,omitempty"`
	// Version applied (gPCFileSysPath GPT.INI / versionNumber).
	// +optional
	Version int64 `json:"version,omitempty"`
	// Links currently set (container DNs).
	// +optional
	Links []string `json:"links,omitempty"`
	// ContentHash of the registry source last applied.
	// +optional
	ContentHash string `json:"contentHash,omitempty"`
	// MachineContentHash and UserContentHash are the hashes of the rendered Registry.pol last applied, per
	// class. They let the operator bump only the version half-word (computer/user) whose content actually
	// changed, so a computer-only edit does not needlessly re-increment the user counter (gpo-ou-findings #5).
	// Empty means the class carries no settings. +optional
	MachineContentHash string `json:"machineContentHash,omitempty"`
	// +optional
	UserContentHash string `json:"userContentHash,omitempty"`
	// TattooingKeys lists the registry keys this GPO writes OUTSIDE the managed Policy hives — they persist
	// after the GPO is unlinked (gpo-ou-findings #4). The machine-readable form of the RegistryTattoo
	// condition: a console reads this list rather than parsing the condition message. Empty when all managed.
	// +optional
	TattooingKeys []string `json:"tattooingKeys,omitempty"`
	// PreservedRegistry is the decoded Registry.pol (policy.json) of an ADOPTED GPO whose content this CR has
	// chosen to keep (adoptGUID set, spec.registry absent). Once adopted the GPO leaves
	// SambaDomain.status.unmanagedGPODetails, so a console reads this to "reprise" the content later (create
	// the matching ConfigMap + declare spec.registry) without losing the values it never saw. Empty otherwise.
	// +optional
	PreservedRegistry string `json:"preservedRegistry,omitempty"`
	// PreservedLinks are the container DNs an ADOPTED GPO keeps because this CR left spec.links unset — the
	// machine-readable form of what adoption preserved, so a console can declare them later. Empty otherwise.
	// +optional
	PreservedLinks []string `json:"preservedLinks,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sgp
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domainRef.name`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="GUID",type=string,JSONPath=`.status.guid`

// SambaGroupPolicy is a Group Policy Object of a Managed domain.
type SambaGroupPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaGroupPolicySpec   `json:"spec"`
	Status            SambaGroupPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaGroupPolicyList contains a list of SambaGroupPolicy.
type SambaGroupPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaGroupPolicy `json:"items"`
}

func init() {
	registerTypes(&SambaGroupPolicy{}, &SambaGroupPolicyList{})
}
