package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// CertEnrollAuth is the client authentication mode of the enrollment endpoints (Windows selects the mode by
// URL path). The enum reserves all planned modes; only some may be implemented at a given time.
// +kubebuilder:validation:Enum=mtls;kerberos;usernamePassword
type CertEnrollAuth string

const (
	// CertAuthMTLS authenticates clients by mutual TLS (a client certificate). Implemented.
	CertAuthMTLS CertEnrollAuth = "mtls"
	// CertAuthKerberos authenticates by HTTP Negotiate/SPNEGO (seamless AD SSO). Planned.
	CertAuthKerberos CertEnrollAuth = "kerberos"
	// CertAuthUsernamePassword authenticates by WS-Security UsernameToken (bound against AD). Planned (PoC).
	CertAuthUsernamePassword CertEnrollAuth = "usernamePassword"
)

// SambaCertEnrollmentSpec declares a Certificate Enrollment Web Services endpoint (MS-XCEP/MS-WSTEP) that
// replaces AD CS autoenrollment. It references an existing OpenBao/Vault PKI (never deployed by the
// operator) and issues certificates through it.
type SambaCertEnrollmentSpec struct {
	// Hibernation frees this component's compute while keeping its state. When true, the operator scales it to
	// zero replicas (Deployment-backed components) or deletes its pod while keeping its PVC (pod-backed). Clearing
	// it brings the component back. Hibernating a whole domain is spec.hibernation on the SambaDomain.
	// +optional
	Hibernation bool `json:"hibernation,omitempty"`

	// DomainRef is the AD domain this enrollment serves (for CA publication and the autoenroll GPO).
	DomainRef LocalRef `json:"domainRef"`
	// OpenBao references the existing PKI backend.
	OpenBao OpenBaoRef `json:"openbao"`
	// Templates map Windows template names to OpenBao PKI roles. The client asks for a template; the server
	// signs with the mapped role.
	// +kubebuilder:validation:MinItems=1
	Templates []CertTemplate `json:"templates"`
	// CertValiditySeconds is the issued-certificate lifetime. The same value drives both the CEP policy
	// advertised to Windows and the CEL issuance role, so they never drift. 0 = operator default (30 days).
	// +optional
	CertValiditySeconds int64 `json:"certValiditySeconds,omitempty"`
	// CertRenewalSeconds is the window before expiry in which Windows renews the certificate (autoenroll does
	// it automatically). 0 = operator default (10 days). Keep it well below CertValiditySeconds.
	// +optional
	CertRenewalSeconds int64 `json:"certRenewalSeconds,omitempty"`
	// Auth is the client authentication mode of the endpoints.
	// +kubebuilder:default=mtls
	// +optional
	Auth CertEnrollAuth `json:"auth,omitempty"`
	// ClientCASecretRef holds the CA bundle used to verify client certificates when Auth is mtls (key
	// "ca.crt" by default). Required for mtls.
	// +optional
	ClientCASecretRef *corev1.LocalObjectReference `json:"clientCASecretRef,omitempty"`
	// ClientCAKey is the key in ClientCASecretRef holding the CA bundle (PEM).
	// +kubebuilder:default=ca.crt
	// +optional
	ClientCAKey string `json:"clientCAKey,omitempty"`
	// Kerberos configures SPNEGO authentication, required when Auth is kerberos (the mode Windows uses for
	// machine autoenrollment). The operator, via the DC agent, provisions a service account, the SPN
	// HTTP/<hostname>, a keytab Secret, and — unless ManageDNS is false — an AD DNS record for <hostname>.
	// +optional
	Kerberos *KerberosSpec `json:"kerberos,omitempty"`
	// TLS is the enrollment server's own certificate (HTTPS), issued by cert-manager.
	TLS TLSSpec `json:"tls"`
	// PublishCA publishes the PKI's issuing CA to the directory (NTAuth + root store) via a managed
	// SambaTrustedCA, so issued certificates are trusted for logon.
	// +kubebuilder:default=true
	// +optional
	PublishCA *bool `json:"publishCA,omitempty"`
	// Autoenroll installs the autoenrollment Group Policy (via a managed SambaGroupPolicy) pointing domain
	// clients at this CEP endpoint.
	// +kubebuilder:default=true
	// +optional
	Autoenroll *bool `json:"autoenroll,omitempty"`
	// PublishUserCertificate makes the in-DC agent publish issued S/MIME certificates (emailProtection EKU)
	// into each enrollee's AD userCertificate attribute, so S/MIME encryption discovers recipients via the
	// directory (GAL / LDAP) — the same end state as an AD CS template with the "publish to AD" flag, except
	// the agent reconciles it from the PKI rather than the CA writing synchronously. Issued certs are read
	// unauthenticated from OpenBao and written with a local ldb modify, so no extra credential is needed.
	// Off by default (it writes a directory attribute on user objects domain-wide).
	// +kubebuilder:default=false
	// +optional
	PublishUserCertificate *bool `json:"publishUserCertificate,omitempty"`
	// ServiceType of the enrollment endpoint. LoadBalancer/NodePort expose it to clients outside the cluster.
	// +kubebuilder:validation:Enum=ClusterIP;LoadBalancer;NodePort
	// +kubebuilder:default=ClusterIP
	// +optional
	ServiceType corev1.ServiceType `json:"serviceType,omitempty"`
	// Scheduling constrains where the enrollment server runs.
	// +optional
	Scheduling SchedulingSpec `json:"scheduling,omitempty"`
}

// OpenBaoRef references an existing OpenBao/Vault PKI secrets engine. The operator never creates it.
type OpenBaoRef struct {
	// Address is the base URL, e.g. http://openbao-internal.openbao.svc:8200.
	// +kubebuilder:validation:MinLength=1
	Address string `json:"address"`
	// Mount is the PKI secrets engine mount path, e.g. "pki".
	// +kubebuilder:validation:MinLength=1
	Mount string `json:"mount"`
	// PublicAddress, when set, is the client-reachable base URL of OpenBao (e.g. http://pki.example.com:8200,
	// typically the LoadBalancer address), used to build the CRL distribution point embedded in issued
	// certificates so Windows can check revocation. Address is usually in-cluster and not reachable by the
	// enrolled machines; PublicAddress is where they fetch the CRL (<PublicAddress>/v1/<mount>/crl). When set,
	// the provisioning init container also enables the mount's CRL auto-rebuild (an expired CRL makes Windows
	// reject the cert chain, CRYPT_E_NO_REVOCATION_CHECK). Omit it to embed no distribution point.
	// +optional
	PublicAddress string `json:"publicAddress,omitempty"`
	// TokenSecretRef holds a static token with capability to sign on <mount>/cel/sign/<role>. The operator
	// mounts it into the enrollment server; it is not an AD credential. Optional when
	// KubernetesAuth is set (the runtime then logs in with the pod ServiceAccount instead).
	// +optional
	TokenSecretRef SecretKeyRef `json:"tokenSecretRef,omitempty"`
	// KubernetesAuth, when set, makes the RUNTIME enrollment server authenticate to OpenBao with its pod
	// ServiceAccount (OpenBao Kubernetes auth) instead of a static token: it logs in for a short-lived,
	// sign-scoped token it renews, so no long-lived OpenBao token is mounted in the long-running pod. The
	// ServiceAccount must be bound in an OpenBao kubernetes role to the sign policy (admin-provisioned). TokenSecretRef is then unused by the runtime; the provision/revoke init/Job paths keep
	// their own static tokens. See audit/CES-HARDENING-PLAN.md (#3).
	// +optional
	KubernetesAuth *OpenBaoKubernetesAuth `json:"kubernetesAuth,omitempty"`
	// ProvisionTokenSecretRef, when set, holds a more privileged token allowed to write <mount>/cel/roles/*.
	// The operator mounts it into a one-shot init container that creates/updates the CEL issuance role for
	// each template (subject from the authenticated identity, fixed key usage/EKU/validity, the certificate
	// -template extension) before the enrollment server starts. The operator never reads it (kubelet mounts
	// it); the runtime server keeps only the sign-only TokenSecretRef. Omit it to provision the CEL roles
	// out-of-band instead.
	// +optional
	ProvisionTokenSecretRef *SecretKeyRef `json:"provisionTokenSecretRef,omitempty"`
	// RevokeTokenSecretRef, when set, holds a token allowed to write <mount>/revoke. The operator mounts it
	// into the one-shot Job a SambaCertRevocation drives; it is never read by the operator and is distinct from
	// the sign-only runtime token. Required only if you use SambaCertRevocation for this
	// enrollment's PKI; omit it otherwise.
	// +optional
	RevokeTokenSecretRef *SecretKeyRef `json:"revokeTokenSecretRef,omitempty"`
	// PublishTokenSecretRef, when set, holds a read-only token the in-DC agent uses to enumerate issued
	// certificates (list <mount>/certs) and read them (read <mount>/cert/*) in order to publish S/MIME certs
	// into userCertificate (spec.publishUserCertificate). Reading an individual cert is unauthenticated on a
	// PKI mount, but listing serials is not, so this token needs only `list` on <mount>/certs (and read on
	// <mount>/cert/* if you want to scope it explicitly). Required only when publishUserCertificate is true.
	// +optional
	PublishTokenSecretRef *SecretKeyRef `json:"publishTokenSecretRef,omitempty"`
}

// OpenBaoKubernetesAuth configures the runtime enrollment server to log in to OpenBao with its pod
// ServiceAccount (OpenBao Kubernetes auth method) for a short-lived token, instead of mounting a static one.
type OpenBaoKubernetesAuth struct {
	// Role is the OpenBao kubernetes auth role bound to the pod ServiceAccount (and to the sign policy).
	// +kubebuilder:validation:MinLength=1
	Role string `json:"role"`
	// Path is the auth method mount path in OpenBao. Default "kubernetes".
	// +optional
	Path string `json:"path,omitempty"`
	// ServiceAccountName is the pod ServiceAccount to run as and log in with. The operator creates it (owned
	// by this SambaCertEnrollment); the OpenBao admin only binds this name in the role's
	// bound_service_account_names. Empty uses the namespace "default" SA (not created).
	// +optional
	ServiceAccountName string `json:"serviceAccountName,omitempty"`
	// Audience is the audience of the projected ServiceAccount token; set it to match the OpenBao role's
	// audience if that role constrains one. Empty uses the API server's default audience.
	// +optional
	Audience string `json:"audience,omitempty"`
}

// CertTemplate maps a Windows certificate template name to an OpenBao PKI role.
type CertTemplate struct {
	// Name is the template name advertised in CEP and sent by the client in the CES request.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
	// Role is the OpenBao PKI role used to sign for this template.
	// +kubebuilder:validation:MinLength=1
	Role string `json:"role"`
	// Scope is the certificate subject type the template targets: "machine" (computer autoenrollment: DNS
	// subject, GeneralMachineType), "user" (per-user autoenrollment: directory subject + UPN SAN), "logon"
	// (a user template whose EKU also carries Smart Card Logon), "logonsid" (like "logon", and also stamps
	// the account SID from the caller's PAC — the KB5014754 strong mapping the KDC requires for PKINIT logon),
	// or "smime" (a user template whose EKU carries emailProtection and whose SAN adds the rfc822 email, for
	// S/MIME signing and encryption). It drives the CEP template flags (user vs machine engine) and the issued
	// EKU. "logon"/"logonsid"/"smime" are user subtypes: same subject/engine as "user", with the extra EKU.
	// +kubebuilder:validation:Enum=machine;user;logon;logonsid;smime
	// +kubebuilder:default=machine
	// +optional
	Scope string `json:"scope,omitempty"`
	// IssuerRef names the OpenBao PKI issuer (name or id) that signs certificates for this template. Empty
	// uses OpenBao's "default" issuer. Give the logon template ("logon"/"logonsid") a DEDICATED issuer and
	// publish ONLY that issuer in NTAuth (a SambaTrustedCA with ntAuth:true for it, the signing CA out of
	// NTAuth): the KDC anchors then trust only the logon CA, so a certificate signed by any other issuer
	// cannot be used for PKINIT logon whatever its SID — removing Domain-Admin-equivalence from the other
	// templates' signing tokens. See audit/CES-HARDENING-PLAN.md (#2).
	// +optional
	IssuerRef string `json:"issuerRef,omitempty"`
}

// KerberosSpec configures SPNEGO authentication for the enrollment endpoints.
type KerberosSpec struct {
	// Hostname is the FQDN clients reach the endpoint at and the SPN host (HTTP/<hostname>). It must live in
	// the domain's DNS zone. Defaults to <name>.<domain realm, lower-cased>.
	// +optional
	Hostname string `json:"hostname,omitempty"`
	// ManageDNS lets the operator register (and maintain) the AD DNS record for Hostname pointing at the
	// enrollment Service. Set false to manage the record yourself.
	// +kubebuilder:default=true
	// +optional
	ManageDNS *bool `json:"manageDNS,omitempty"`
}

// SambaCertEnrollmentStatus is the observed state.
type SambaCertEnrollmentStatus struct {
	// CEPEndpoint / CESEndpoint are the advertised URLs.
	// +optional
	CEPEndpoint string `json:"cepEndpoint,omitempty"`
	// +optional
	CESEndpoint string `json:"cesEndpoint,omitempty"`
	// CEPolicyID is the stable GUID (braced, e.g. {43f162bb-...}) identifying this enrollment policy — the
	// Windows PolicyServers subkey name and registered PolicyID. Derived from the CR identity (ns/name). Exposed
	// so an autoenrollment GPO authored elsewhere (e.g. a UI bridge when spec.autoenroll is off) uses the exact
	// same id as the operator-managed policy, without re-deriving it.
	// +optional
	CEPolicyID string `json:"cepPolicyID,omitempty"`
	// CAThumbprint is the SHA-256 of the published issuing CA (when PublishCA is set).
	// +optional
	CAThumbprint string `json:"caThumbprint,omitempty"`
	// CASecretUID is the UID of the CA Secret the operator created. A rotation deletes it only with this UID
	// as a precondition, so a Secret of the same name the operator did not create is never destroyed (R-01).
	// +optional
	CASecretUID string `json:"caSecretUID,omitempty"`
	// KerberosAccount is the sAMAccountName last provisioned for this enrollment. If it changes (e.g. a long
	// name whose truncation now carries a hash — S-21), the operator removes the previous account before
	// creating the new one, so two accounts never share the HTTP/<host> SPN.
	// +optional
	KerberosAccount string `json:"kerberosAccount,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sce,path=sambacertenrollments
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 20",message="name must be at most 20 characters"
// +kubebuilder:printcolumn:name="Domain",type=string,JSONPath=`.spec.domainRef.name`
// +kubebuilder:printcolumn:name="Auth",type=string,JSONPath=`.spec.auth`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// SambaCertEnrollment is an MS-XCEP/MS-WSTEP certificate enrollment endpoint backed by OpenBao PKI,
// replacing AD CS autoenrollment.
type SambaCertEnrollment struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              SambaCertEnrollmentSpec   `json:"spec"`
	Status            SambaCertEnrollmentStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// SambaCertEnrollmentList contains a list of SambaCertEnrollment.
type SambaCertEnrollmentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []SambaCertEnrollment `json:"items"`
}

func init() {
	registerTypes(&SambaCertEnrollment{}, &SambaCertEnrollmentList{})
}
