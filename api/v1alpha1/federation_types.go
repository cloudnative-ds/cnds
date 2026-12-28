package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SambaFederationSpec adapts a SambaServiceAccount's output into what an external identity provider needs,
// rendered for a chosen target. cnds never deploys or configures the IdP and never reads
// a Secret: it derives the connection facts itself and references the service account's
// Secret(s) in what it renders — the consumer (a GitOps pipeline, Crossplane, a script) applies/reads them.
type SambaFederationSpec struct {
	// Hibernation frees this component's compute while keeping its state. When true, the operator scales it to
	// zero replicas (Deployment-backed components) or deletes its pod while keeping its PVC (pod-backed). Clearing
	// it brings the component back. Hibernating a whole domain is spec.hibernation on the SambaDomain.
	// +optional
	Hibernation bool `json:"hibernation,omitempty"`

	// ServiceAccountRef is the SambaServiceAccount (same namespace) whose connection + keytab Secrets this
	// federation adapts. Its account supplies the bind identity; this resource adds only federation shape.
	ServiceAccountRef LocalRef `json:"serviceAccountRef"`
	// Realm is the identity-provider realm the rendered configuration targets.
	// +optional
	Realm string `json:"realm,omitempty"`
	// UsersDN overrides the LDAP user search base; empty means the service account's base DN.
	// +optional
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9=,. _-]*$`
	UsersDN string `json:"usersDN,omitempty"`
	// Kerberos, when set (and the service account exports a keytab), wires browser SSO (SPNEGO).
	// +optional
	Kerberos *FederationKerberos `json:"kerberos,omitempty"`
	// CATrustInjection, when enabled, additionally renders CA-trust material for the LDAPS bind: a
	// trust-manager Bundle (CA inLine) and the Keycloak spec.truststores fragment, as extra keys of the
	// crossplane output. Render-only — the operator never patches the IdP or writes in its namespace.
	// Opt-in (default off).
	// +optional
	CATrustInjection *CATrustInjection `json:"caTrustInjection,omitempty"`
	// Gateway, when enabled, makes the operator deploy a managed LDAP->GSSAPI gateway in this namespace and
	// point the rendered IdP configuration at it instead of directly at Samba. This is what lets federation
	// work against a Hardened domain: the IdP simple-binds to the gateway with a local credential
	// the operator generates, the gateway carries searches upstream over SASL/GSSAPI (no NTLM, no simple
	// bind) and validates user passwords by Kerberos AS-REQ. Requires the service account to export a keytab
	// (keytabSecretName) and to declare the gateway LDAP SPN in servicePrincipalNames.
	// +optional
	Gateway *FederationGateway `json:"gateway,omitempty"`
	// Target selects what the operator renders and where.
	Target FederationTarget `json:"target"`
}

// FederationGateway configures the managed LDAP->GSSAPI gateway (roadmap V13). When enabled the
// operator renders a Deployment (slapd + a small Go front), a Service, a ConfigMap (slapd.conf + krb5.conf)
// and a create-once Secret holding the local bind credential the IdP uses to reach the gateway.
type FederationGateway struct {
	// Enabled turns the managed gateway on. Default false.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// Image overrides the gateway image; empty uses the operator's configured ldap-proxy image.
	// +optional
	Image string `json:"image,omitempty"`
	// TLS is the cert-manager issuer that signs the gateway front's LDAPS certificate (S-02). The front
	// serves LDAPS only; the IdP must trust this issuer's CA (see spec.caTrustInjection). Required for a
	// gateway: without it the front has no certificate.
	// +optional
	TLS *TLSSpec `json:"tls,omitempty"`
	// ServiceType is the gateway Service type. Only ClusterIP (default) is accepted. The front now serves
	// LDAPS, so confidentiality is covered — but an off-cluster endpoint is an AD password oracle (each bind
	// triggers a Kerberos AS-REQ for the named user: password probing, account lockout). LoadBalancer stays
	// refused until per-account/per-source rate limiting exists (S-02).
	// +optional
	// +kubebuilder:validation:Enum=ClusterIP
	ServiceType string `json:"serviceType,omitempty"`
	// Scheduling pins the gateway Pod (nodeSelector/affinity/tolerations/priorityClassName).
	// +optional
	Scheduling *SchedulingSpec `json:"scheduling,omitempty"`
}

// CATrustInjection configures the render-only CA-trust output: a trust-manager Bundle + a
// Keycloak truststores fragment. Nothing is applied by the operator.
type CATrustInjection struct {
	// Enabled turns the CA-trust rendering on. Default false.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// KeycloakRef names the Keycloak CR (k8s.keycloak.org) and its namespace the rendered fragment targets.
	// It is only written into the rendered YAML (the Bundle's target namespace + the fragment) — the
	// operator never reads or patches that CR.
	KeycloakRef ObjectRef `json:"keycloakRef"`
	// CABundleConfigMap names a ConfigMap in the SambaFederation's OWN namespace holding the domain CA PEM
	// (public material, never a Secret). Put the CA there via trust-manager or by hand.
	CABundleConfigMap CABundleRef `json:"caBundleConfigMap"`
}

// ObjectRef names a namespaced object.
type ObjectRef struct {
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
	// +kubebuilder:validation:MinLength=1
	Namespace string `json:"namespace"`
}

// CABundleRef points at a ConfigMap key (in the SambaFederation's namespace) holding a CA PEM bundle.
type CABundleRef struct {
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
	// Key is the ConfigMap data key holding the PEM; defaults to "ca.crt".
	// +optional
	Key string `json:"key,omitempty"`
}

// FederationKerberos configures the SSO (SPNEGO) half of the federation.
type FederationKerberos struct {
	// ServerPrincipal is the IdP service principal the keytab holds, e.g. HTTP/sso.corp.cnds.test. Its
	// host part MUST be the hostname the browser reaches the IdP at, or the ticket will not match.
	// +kubebuilder:validation:MinLength=3
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9._:/@-]+$`
	ServerPrincipal string `json:"serverPrincipal"`
	// DNSTarget, when set, makes the operator create a managed SambaDNSRecord (the principal's host -> this
	// address) so the SSO hostname resolves to the IdP — the one SSO link the IdP side cannot provide.
	// +optional
	DNSTarget string `json:"dnsTarget,omitempty"`
}

// FederationTarget selects the rendered output format.
type FederationTarget struct {
	// Type is the output format.
	// +kubebuilder:validation:Enum=secret;crossplane
	Type string `json:"type"`
	// OutputName is the Secret (type=secret) or ConfigMap (type=crossplane) the operator writes with the
	// rendered result. Defaults to "<name>-federation".
	// +optional
	OutputName string `json:"outputName,omitempty"`
	// ProviderConfigRef is the Crossplane keycloak ProviderConfig name referenced by the rendered CRs
	// (type=crossplane only).
	// +optional
	ProviderConfigRef string `json:"providerConfigRef,omitempty"`
	// ProviderConfigKind is the kind the rendered providerConfigRef points at (type=crossplane, namespaced
	// model only): "ProviderConfig" (default, same namespace) or "ClusterProviderConfig" (cluster-scoped,
	// lets the rendered CR live next to the bind Secret in any namespace).
	// +optional
	// +kubebuilder:validation:Enum=ProviderConfig;ClusterProviderConfig
	ProviderConfigKind string `json:"providerConfigKind,omitempty"`
	// Namespaced selects the Crossplane v2 namespaced API (keycloak.m.crossplane.io) instead of the
	// cluster-scoped one (keycloak.crossplane.io). In the namespaced model the bind Secret has no namespace
	// field, so it must be co-located with the rendered CR (type=crossplane only).
	// +optional
	Namespaced bool `json:"namespaced,omitempty"`
	// OutputNamespace overrides the namespace of the rendered CR (type=crossplane). Defaults to the
	// SambaFederation's namespace. Set it where the bind Secret and ProviderConfig live (namespaced model).
	// +optional
	OutputNamespace string `json:"outputNamespace,omitempty"`
}

// SambaFederationStatus is the observed state of a SambaFederation.
type SambaFederationStatus struct {
	// Conditions holds the Ready condition.
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// OutputRef is the Secret/ConfigMap the operator rendered.
	// +optional
	OutputRef string `json:"outputRef,omitempty"`
	// GatewayRef is the in-cluster address (host:port) of the managed gateway Service, when deployed.
	// +optional
	GatewayRef string `json:"gatewayRef,omitempty"`
	// ConnectionURL records the LDAP URL last written into the connection Secret. The operator holds
	// secrets create/delete (not update), so when this no longer matches the computed URL
	// (e.g. a plaintext ldap:// federation now moving to ldaps:// under S-02) the connection Secret is
	// deleted and recreated. It is a one-shot migration marker, not continuous reconciliation.
	// +optional
	ConnectionURL string `json:"connectionURL,omitempty"`
	// ConnectionSecretUID is the UID of the connection Secret this federation created. A migration deletes
	// the Secret only with this UID as a precondition, so a Secret of the same name the operator did not
	// create (a name taken from spec could point anywhere) is never destroyed (R-01).
	// +optional
	ConnectionSecretUID string `json:"connectionSecretUID,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Account",type=string,JSONPath=`.spec.serviceAccountRef.name`
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.target.type`
// +kubebuilder:printcolumn:name="Output",type=string,JSONPath=`.status.outputRef`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// SambaFederation renders a SambaServiceAccount's output into an IdP federation configuration for a target.
type SambaFederation struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaFederationSpec   `json:"spec"`
	Status            SambaFederationStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaFederationList contains a list of SambaFederation.
type SambaFederationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaFederation `json:"items"`
}

func init() {
	registerTypes(&SambaFederation{}, &SambaFederationList{})
}
