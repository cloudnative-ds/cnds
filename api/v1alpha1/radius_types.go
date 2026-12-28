package v1alpha1

import (
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaRadiusSpec deploys a FreeRADIUS server for network authentication (802.1X, VPN) with EAP-TLS: clients
// present a certificate issued by a trusted CA (the one published with SambaTrustedCA). EAP-TLS needs no
// domain join and no credentials in the pod; the operator renders the configuration.
type SambaRadiusSpec struct {
	// Hibernation frees this component's compute while keeping its state. When true, the operator scales it to
	// zero replicas (Deployment-backed components) or deletes its pod while keeping its PVC (pod-backed). Clearing
	// it brings the component back. Hibernating a whole domain is spec.hibernation on the SambaDomain.
	// +optional
	Hibernation bool `json:"hibernation,omitempty"`

	// DomainRef is the domain this RADIUS serves (realm context; used by PEAP later).
	DomainRef LocalRef `json:"domainRef"`
	// TLS is the server certificate (EAP tunnel), issued by cert-manager (Vault/OpenBAO possible).
	TLS TLSSpec `json:"tls"`
	// ClientCASecretRef holds the CA that signs client certificates (publish it also with SambaTrustedCA so
	// the directory trusts it). FreeRADIUS validates EAP-TLS client certificates against it.
	ClientCASecretRef corev1.LocalObjectReference `json:"clientCASecretRef"`
	// ClientCAKey is the key in the Secret holding the CA certificate (PEM).
	// +kubebuilder:default=ca.crt
	// +optional
	ClientCAKey string `json:"clientCAKey,omitempty"`
	// Clients are the network access servers (NAS) allowed to query this server.
	// +kubebuilder:validation:MinItems=1
	Clients []RadiusClient `json:"clients"`
	// Methods enabled on the server. "eap-tls" (default, certificate-based, no domain join) is always safe.
	// "ttls-pap" validates passwords via Kerberos (requires a domain join for the server keytab; Hardened-safe,
	// no NTLM). "peap-mschapv2" validates passwords via NTLM: it requires a join AND raises
	// SecurityProfileWeakened.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:default={eap-tls}
	// +optional
	Methods []string `json:"methods,omitempty"`
	// Join provides the one-time credentials to join the domain, required when a password method is enabled
	// (the server needs a machine keytab). Mirrors the file server join.
	// +optional
	Join *RadiusJoin `json:"join,omitempty"`
	// ServiceType of the RADIUS endpoint. LoadBalancer exposes it to external NAS.
	// +kubebuilder:validation:Enum=ClusterIP;LoadBalancer;NodePort
	// +kubebuilder:default=ClusterIP
	// +optional
	ServiceType corev1.ServiceType `json:"serviceType,omitempty"`
	// Scheduling constrains where the RADIUS pod runs.
	// +optional
	Scheduling SchedulingSpec `json:"scheduling,omitempty"`
}

// RadiusClient is a network access server authorized to query the RADIUS server.
type RadiusClient struct {
	// Name of the client (a FreeRADIUS section name: letters, digits, -_).
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`
	Name string `json:"name"`
	// Subnet is the NAS address or CIDR (e.g. 10.0.0.0/24). IP/CIDR characters only — a space or newline would
	// split the generated clients.conf line and inject an extra NAS client (N-03); the operator also drops
	// malformed entries at render.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:Pattern=`^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$`
	Subnet string `json:"subnet"`
	// SecretRef holds the shared secret (key "secret"). The operator never reads it: it is mounted into the
	// pod, which assembles clients.conf locally.
	SecretRef corev1.LocalObjectReference `json:"secretRef"`
}

// RadiusJoin holds the one-time credentials used to join the domain (a machine keytab for password methods).
type RadiusJoin struct {
	// SecretRef holds the join credentials.
	SecretRef corev1.LocalObjectReference `json:"secretRef"`
	// UsernameKey in the Secret (optional; defaults to Administrator).
	// +optional
	UsernameKey string `json:"usernameKey,omitempty"`
	// PasswordKey in the Secret.
	// +kubebuilder:default=password
	// +optional
	PasswordKey string `json:"passwordKey,omitempty"`
}

// SambaRadiusStatus is the observed state.
type SambaRadiusStatus struct {
	// Endpoint is the RADIUS service address.
	// +optional
	Endpoint string `json:"endpoint,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=srad,path=sambaradiuses
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 15",message="name must be at most 15 characters: it is the server's NetBIOS computer name when it joins the domain"
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domainRef.name`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Endpoint",type=string,JSONPath=`.status.endpoint`

// SambaRadius is a FreeRADIUS server authenticating with EAP-TLS against a trusted CA.
type SambaRadius struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaRadiusSpec   `json:"spec"`
	Status            SambaRadiusStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaRadiusList contains a list of SambaRadius.
type SambaRadiusList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaRadius `json:"items"`
}

func init() {
	registerTypes(&SambaRadius{}, &SambaRadiusList{})
}

// NeedsJoin reports whether any enabled method requires a domain join (keytab).
func (s *SambaRadiusSpec) NeedsJoin() bool {
	for _, m := range s.Methods {
		if m == "ttls-pap" || m == "peap-mschapv2" {
			return true
		}
	}
	return false
}

// Weakens reports whether an enabled method weakens the security profile (NTLM).
func (s *SambaRadiusSpec) Weakens() bool {
	return slices.Contains(s.Methods, "peap-mschapv2")
}
