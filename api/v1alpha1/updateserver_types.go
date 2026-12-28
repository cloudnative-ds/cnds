package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Condition types, reasons and finalizers of the Windows-update CRDs.
const (
	// UpdateServerConditionReady is True when the update-server pod is serving and the metadata store is loaded.
	UpdateServerConditionReady = "Ready"
	// UpdateServerConditionSynced is True when the upstream mirror is up to date (phase 2; declarative for now).
	UpdateServerConditionSynced = "Synced"
	// UpdateServerConditionChannelVerified is True when the served store's lineage channel matches the server's
	// update-channel label (proven provenance). False on a mismatch (the server is serving a store from a
	// different channel than declared — a mis-wired replication). Absent when the server has no channel label.
	UpdateServerConditionChannelVerified = "ChannelVerified"
	// UpdateServerConditionSignatureVerified is True when the catalog's cosign signature verified at startup,
	// False when a server set to verify is serving an unsigned/invalid catalog (absent when no verifyKeyRef).
	UpdateServerConditionSignatureVerified = "SignatureVerified"
	// UpdateApprovalConditionApproved is True when the referenced server is serving the approved updates.
	UpdateApprovalConditionApproved = "Approved"

	UpdateServerFinalizer   = "cnds.dev/updateserver"
	UpdateApprovalFinalizer = "cnds.dev/updateapproval"
)

// UpdateObjectStorageSpec selects an S3 transit bucket as the store backend (the airgap model): the Syncer
// writes the native store (index.json + meta/ + content/) to the bucket and the server reads + serves straight
// from it. The bucket is provisioned through an ObjectBucketClaim; the server and Syncer receive its Secret +
// ConfigMap as environment (the OBC contract), which switches the server into S3 mode automatically.
type UpdateObjectStorageSpec struct {
	// BucketClass is the storage class of the ObjectBucketClaim the operator provisions (e.g. "ceph-bucket").
	// +optional
	BucketClass string `json:"bucketClass,omitempty"`
	// ExistingClaim uses an existing ObjectBucketClaim in this namespace instead of provisioning one.
	// +optional
	ExistingClaim string `json:"existingClaim,omitempty"`
}

// UpdateOCIStorageSpec selects an OCI registry as the store backend (the "updates-from-registry" model): the
// mirror pushes each update (KB) as an OCI artifact under Repository — content as sha256 layers, metadata as a
// typed layer (application/vnd.cnds.update.metadata.v1+xml), the catalog as an OCI index — and the server
// resolves + serves blobs by HTTP Range straight from the registry. Reuses the registry replication an airgap
// already has, with native integrity (sha256) and optional cosign signing. (Range is not an OCI-spec MUST but
// works on every real registry — validated against GHCR and Zot; the server probes a real Range request, not the
// Accept-Ranges header, and falls back to materializing into a local cache if a registry returns 200.)
type UpdateOCIStorageSpec struct {
	// Repository is the registry path the mirror pushes to and the server pulls from, e.g.
	// "ghcr.io/example-org/updates/corp".
	Repository string `json:"repository"`
	// AuthSecretRef is a kubernetes.io/dockerconfigjson Secret with the registry credentials (optional for an
	// anonymous registry).
	// +optional
	AuthSecretRef *LocalRef `json:"authSecretRef,omitempty"`
	// PlainHTTP talks to the registry over HTTP (for a plain in-cluster registry). Default false (HTTPS).
	// +optional
	PlainHTTP bool `json:"plainHTTP,omitempty"`
	// CACertRef is a ConfigMap holding a CA bundle (key "ca.crt") to trust for the registry TLS — for a
	// private-CA (airgap) registry whose cert a public root store does not cover. Unneeded for a public-CA
	// (e.g. Let's Encrypt) registry. Mirror and server both use it (both talk to the registry).
	// +optional
	CACertRef *LocalRef `json:"caCertRef,omitempty"`
}

// UpdateStorageSpec holds the store backend — exactly one of two, both servable by HTTP Range: ObjectStorage
// (S3 transit bucket via an ObjectBucketClaim) or OCI (an OCI registry path). (A local filesystem backend
// exists only for the standalone CLI mirror — `update-mirror --local-dir` to seed a full airgap — not as a CRD
// option: an in-cluster server reads S3 or OCI.)
type UpdateStorageSpec struct {
	// ObjectStorage selects an S3 transit bucket (airgap model).
	// +optional
	ObjectStorage *UpdateObjectStorageSpec `json:"objectStorage,omitempty"`
	// OCI selects an OCI registry path as the store ("updates-from-registry").
	// +optional
	OCI *UpdateOCIStorageSpec `json:"oci,omitempty"`
}

// UpdateUpstreamSpec is the declarative description of what is mirrored from Microsoft Update. In v1 the
// mirror is pre-loaded onto the metadata volume by hand; this block records intent and drives a future sync
// Job (phase 2) that fetches metadata and content from Microsoft.
type UpdateUpstreamSpec struct {
	// Products to mirror, by their Microsoft Update product title (e.g. "Microsoft Server operating system-21H2").
	// +optional
	Products []string `json:"products,omitempty"`
	// Classifications to mirror (e.g. "Security Updates", "Critical Updates").
	// +optional
	Classifications []string `json:"classifications,omitempty"`
	// SSLCertBundleRef is a Secret/ConfigMap holding extra CA roots (e.g. "Microsoft Root CA 2011") the sync
	// needs to reach Microsoft, scoped to the sync pod rather than the node trust store.
	// +optional
	SSLCertBundleRef *LocalRef `json:"sslCertBundleRef,omitempty"`
	// Schedule is the cron schedule of the Syncer CronJob (default "17 3 * * *", nightly).
	// +optional
	Schedule string `json:"schedule,omitempty"`
}

// UpdateServeSpec configures the client-facing Service (the endpoint whose address goes into the GPO WUServer).
type UpdateServeSpec struct {
	// ServiceType of the client-facing Service. LoadBalancer gives the stable address clients point at.
	// +kubebuilder:default=LoadBalancer
	// +kubebuilder:validation:Enum=LoadBalancer;ClusterIP;NodePort
	// +optional
	ServiceType corev1.ServiceType `json:"serviceType,omitempty"`
	// Port the server listens on and the Service exposes. MS-WUSP convention is 8530 (HTTP).
	// +kubebuilder:default=8530
	// +optional
	Port int32 `json:"port,omitempty"`
	// Annotations added to the Service (e.g. to request a specific LoadBalancer address).
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
	// IncludeSuperseded also offers approved updates that newer ones supersede. By default only the latest
	// non-superseded revision of each update is served (the faithful WSUS behavior). Enable this to patch a
	// down-level client stuck below a servicing checkpoint, where the latest cumulative is not directly
	// installable and an intermediate (now superseded) one must be offered first.
	// +optional
	IncludeSuperseded bool `json:"includeSuperseded,omitempty"`
	// VerifyKeyRef is a Secret holding a cosign public key (key "cosign.pub") used to verify the catalog's
	// cosign signature (an OCI 1.1 referrer) before serving. Only meaningful for an OCI store. Empty = no
	// verification.
	// +optional
	VerifyKeyRef *LocalRef `json:"verifyKeyRef,omitempty"`
	// RequireSignature refuses to serve if the catalog signature is missing or invalid (fail-closed). Ignored
	// without VerifyKeyRef. It is MANDATORY (must be true) for an OCI store — serving unverified registry
	// content is refused by design (a CEL rule enforces verifyKeyRef + requireSignature when storage is OCI).
	// It stays optional and defaults false only for an objectStorage (S3) store, whose integrity is the bucket.
	// +optional
	RequireSignature bool `json:"requireSignature,omitempty"`
}

// UpdateSigningSpec makes the mirror sign the published catalog with cosign, as an OCI 1.1 referrer (the
// standard — Harbor/zot show it as a signature.cosign accessory and `cosign verify` validates it). Key-based and
// airgap-native (no Fulcio, no Rekor). Only meaningful for an OCI store.
type UpdateSigningSpec struct {
	// KeyRef is a Secret holding the cosign private key. Expected keys: "cosign.key" (the PEM private key) and,
	// if the key has a passphrase, "cosign.password". This is exactly the Secret `cosign generate-key-pair
	// k8s://<ns>/<name>` produces.
	KeyRef LocalRef `json:"keyRef"`
}

// UpdateServerSpec defines a CNDS Windows-update server: a update-server deployment serving a mirrored store. The
// store is populated by a separate UpdateMirror (airgap: the mirror runs in the internet zone, the server in
// the isolated zone; the S3 transit bucket is the only thing that crosses between them).
//
// +kubebuilder:validation:XValidation:rule="!(has(self.serve) && has(self.serve.requireSignature) && self.serve.requireSignature && has(self.storage.oci) && has(self.storage.oci.plainHTTP) && self.storage.oci.plainHTTP)",message="serve.requireSignature is not supported with storage.oci.plainHTTP: a signature fetched over plain HTTP is not integrity-protected (a MITM can forge it), so verifying it proves nothing. Use a TLS registry (caCertRef for a private CA) for a verified store, or drop requireSignature."
// +kubebuilder:validation:XValidation:rule="!has(self.storage.oci) || (has(self.serve) && has(self.serve.verifyKeyRef) && has(self.serve.requireSignature) && self.serve.requireSignature)",message="storage.oci must be served signed and fail-closed: set serve.verifyKeyRef (cosign.pub) AND serve.requireSignature: true. Serving unverified registry content is refused by design — use storage.objectStorage (S3) if you cannot sign (bucket integrity stands in)."
type UpdateServerSpec struct {
	// Hibernation frees this component's compute while keeping its state. When true, the operator scales it to
	// zero replicas (Deployment-backed components) or deletes its pod while keeping its PVC (pod-backed). Clearing
	// it brings the component back. Hibernating a whole domain is spec.hibernation on the SambaDomain.
	// +optional
	Hibernation bool `json:"hibernation,omitempty"`

	// Storage holds the metadata and content volumes (the S3 transit bucket an UpdateMirror writes to, or PVCs).
	Storage UpdateStorageSpec `json:"storage"`
	// Serve configures the client-facing Service.
	// +optional
	Serve UpdateServeSpec `json:"serve,omitempty"`
	// Image of the update-server container, pinned by digest. Empty means the operator image (which ships /update-server).
	// +optional
	Image string `json:"image,omitempty"`
	// Scheduling constrains where the server pod runs.
	// +optional
	Scheduling SchedulingSpec `json:"scheduling,omitempty"`
	// Resources of the update-server container.
	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`
}

// UpdateServerStatus is the observed state of an UpdateServer.
// UpdateSignatureStatus is the observed result of the catalog's cosign signature verification at server startup.
type UpdateSignatureStatus struct {
	// Mode is the verification mode in effect: "verify" (warn on failure) or "require" (refuse to serve).
	// +optional
	Mode string `json:"mode,omitempty"`
	// Verified is true when the catalog's signature validated against the configured public key.
	// +optional
	Verified bool `json:"verified"`
	// Digest is the catalog digest that was verified, when known.
	// +optional
	Digest string `json:"digest,omitempty"`
	// CheckedAt is when the verification ran.
	// +optional
	CheckedAt *metav1.Time `json:"checkedAt,omitempty"`
	// Error is the verification failure, if any (empty when verified).
	// +optional
	Error string `json:"error,omitempty"`
}

type UpdateServerStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Phase is a coarse lifecycle summary.
	// +kubebuilder:validation:Enum=Pending;Provisioning;Syncing;Ready;Degraded
	// +optional
	Phase string `json:"phase,omitempty"`
	// Endpoint is the base URL clients scan against — the value to put in the GPO WUServer/WUStatusServer
	// keys (the two CRDs stay decoupled; the operator does not write the GPO itself).
	// +optional
	Endpoint string `json:"endpoint,omitempty"`
	// OfferedUpdates is the number of software-leaf updates the server currently offers.
	// +optional
	OfferedUpdates int32 `json:"offeredUpdates,omitempty"`
	// Offered is the list of software-leaf updates the server currently offers (KB + title), scraped from the
	// server's /_status (the operator holds no metadata itself).
	// +optional
	// +listType=atomic
	Offered []OfferedUpdateStatus `json:"offered,omitempty"`
	// UnresolvedKBs lists KB numbers approved but absent from the mirror (the server could not resolve them to
	// an update). UpdateApprovals cross-reference this to flag their rejected updates.
	// +optional
	// +listType=atomic
	UnresolvedKBs []string `json:"unresolvedKBs,omitempty"`
	// ClientsContacted is the number of distinct clients that have contacted the server since it started.
	// +optional
	ClientsContacted int32 `json:"clientsContacted,omitempty"`
	// LastClientContact is when a client last contacted the server.
	// +optional
	LastClientContact *metav1.Time `json:"lastClientContact,omitempty"`
	// Signature is the result of verifying the catalog's cosign signature before serving (OCI store, when
	// verifyKeyRef is set). It surfaces the RESULT, not just the config: a server set to verify that is serving
	// an unsigned/invalid catalog shows verified=false here (and a SignatureVerified=False condition).
	// +optional
	Signature *UpdateSignatureStatus `json:"signature,omitempty"`
	// Channel is the lineage channel of the store the server is actually serving (read from the catalog it
	// loaded). Compared to the server's own update-channel label to confirm it serves the intended mirror's
	// store (see the ChannelVerified condition). Empty when the store carries no channel.
	// +optional
	Channel string `json:"channel,omitempty"`
	// CatalogDigest is the OCI manifest digest of the _catalog the server is serving (OCI storage only), set
	// regardless of signature verification. Equal to the feeding UpdateMirror.status.catalogDigest = the server
	// serves exactly the published catalog; different = replication lag. A freshness signal for every server.
	// +optional
	CatalogDigest string `json:"catalogDigest,omitempty"`
	// LastSync is when the upstream mirror was last refreshed (phase 2).
	// +optional
	LastSync *metav1.Time `json:"lastSync,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// OfferedUpdateStatus is one update the server offers, as reported in status for the UI.
type OfferedUpdateStatus struct {
	// GUID of the update (the deployable bundle parent).
	GUID string `json:"guid"`
	// KB article number (without the "KB" prefix), when the title carries one.
	// +optional
	KB string `json:"kb,omitempty"`
	// Title of the update.
	// +optional
	Title string `json:"title,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=updsrv
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Endpoint",type=string,JSONPath=`.status.endpoint`
// +kubebuilder:printcolumn:name="Offered",type=integer,JSONPath=`.status.offeredUpdates`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// UpdateServer is a CNDS Windows-update server: it serves mirrored Microsoft updates over MS-WUSP to
// Windows clients, replacing a Windows Server Update Services so airgapped machines can patch.
type UpdateServer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   UpdateServerSpec   `json:"spec,omitempty"`
	Status UpdateServerStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// UpdateServerList contains a list of UpdateServer.
type UpdateServerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []UpdateServer `json:"items"`
}

// UpdateMirrorSpec defines the internet-zone half of the airgap pipeline: pull a selection of Microsoft
// updates (MS-WSUSSS) and write the native store into an S3 transit bucket, on a schedule. An UpdateServer in
// the (possibly separate, isolated) zone then reads and serves that same bucket. Decoupled from UpdateServer
// on purpose: in full airgap the two live in different clusters and share only the bucket.
//
// +kubebuilder:validation:XValidation:rule="!(has(self.signing) && has(self.storage.oci) && has(self.storage.oci.plainHTTP) && self.storage.oci.plainHTTP)",message="signing is not supported with storage.oci.plainHTTP: a cosign signature pushed over plain HTTP is not integrity-protected (a MITM can swap catalog and signature together), which defeats the point of signing. Use a TLS registry (caCertRef for a private CA) for a signed store, or drop signing."
// +kubebuilder:validation:XValidation:rule="!has(self.storage.oci) || has(self.signing)",message="storage.oci requires signing: an unsigned catalog in a registry cannot be trusted by the server (the tag->digest mapping has no authenticity). Set spec.signing.keyRef (cosign) over a TLS registry, or use storage.objectStorage (S3) where bucket integrity stands in."
type UpdateMirrorSpec struct {
	// Upstream is what to mirror from Microsoft (products, classifications, CA bundle, cron schedule).
	Upstream UpdateUpstreamSpec `json:"upstream"`
	// Storage is the S3 transit bucket the mirror writes to (objectStorage), or a PVC store.
	Storage UpdateStorageSpec `json:"storage"`
	// Image of the update-mirror container, pinned by digest. Empty means the operator-configured default.
	// +optional
	Image string `json:"image,omitempty"`
	// Scheduling constrains where the mirror CronJob pods run.
	// +optional
	Scheduling SchedulingSpec `json:"scheduling,omitempty"`
	// Resources of the update-mirror container.
	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`
	// Signing, if set, makes the mirror cosign-sign the published catalog (OCI store only).
	// +optional
	Signing *UpdateSigningSpec `json:"signing,omitempty"`
	// Retention, if set, garbage-collects the payload (.cab) of superseded updates to reclaim space.
	// +optional
	Retention *UpdateRetentionSpec `json:"retention,omitempty"`
}

// UpdateRetentionSpec controls garbage collection of superseded content. Only the PAYLOAD (.cab) of a
// superseded update is removed — its metadata/entry stays, so the supersedence tree and client applicability
// evaluation are intact. GC is opt-in and windowed, so a server set to includeSuperseded can still step a
// down-level client through recent checkpoints.
type UpdateRetentionSpec struct {
	// KeepSupersededFor keeps the payload of an update for this long AFTER it was superseded, then GCs it. The
	// window is measured from the superseding update's publish date. Accepts a day/week/hour suffix, e.g. "90d",
	// "12w", "720h" (bare number = days). Empty/unset = keep everything (no GC — the default).
	// +optional
	KeepSupersededFor string `json:"keepSupersededFor,omitempty"`
}

// UpdateMirrorStatus is the observed state of an UpdateMirror.
type UpdateMirrorStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Phase is a coarse lifecycle summary.
	// +kubebuilder:validation:Enum=Pending;Provisioning;Syncing;Ready;Degraded
	// +optional
	Phase string `json:"phase,omitempty"`
	// Bucket is the resolved S3 bucket name the mirror writes to (S3 mode).
	// +optional
	Bucket string `json:"bucket,omitempty"`
	// Destination is a human-readable summary of where the mirror writes (e.g. "oci:registry/path" or
	// "s3:bucket").
	// +optional
	Destination string `json:"destination,omitempty"`
	// LastSync is when the mirror CronJob last completed successfully.
	// +optional
	LastSync *metav1.Time `json:"lastSync,omitempty"`
	// LastRun is the summary of the last mirror run. The mirror Job ITSELF writes it (a merge patch on this
	// status subresource, scoped RBAC), because the Job is what produces these numbers — so the operator never
	// reads the destination registry/S3 and needs no credential access (it keeps no secrets:get). The operator
	// owns every other status field and never sets LastRun; resourceVersion optimistic concurrency keeps the two
	// writers from clobbering each other (a conflicting write just retries).
	// +optional
	LastRun *UpdateMirrorRun `json:"lastRun,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// UpdateMirrorRun summarizes one mirror run, reported by the Job that performed it (not read back from the
// destination by the operator). A run is thus never a black box, without the operator holding destination creds.
type UpdateMirrorRun struct {
	// SyncedAt is when the run that produced this summary finished.
	// +optional
	SyncedAt *metav1.Time `json:"syncedAt,omitempty"`
	// Mode is how the run synced: "full" or "incremental".
	// +optional
	Mode string `json:"mode,omitempty"`
	// Entries is the total number of catalog entries currently published (categories + updates).
	// +optional
	Entries int32 `json:"entries,omitempty"`
	// SoftwareUpdates is how many of those entries are software updates (the patchable ones).
	// +optional
	SoftwareUpdates int32 `json:"softwareUpdates,omitempty"`
	// DeltaCategories / DeltaUpdates are how many categories / updates this run actually synced (0 on a
	// steady-state incremental run — nothing changed upstream).
	// +optional
	DeltaCategories int32 `json:"deltaCategories,omitempty"`
	// +optional
	DeltaUpdates int32 `json:"deltaUpdates,omitempty"`
	// ContentBytes is the payload volume streamed on this run.
	// +optional
	ContentBytes int64 `json:"contentBytes,omitempty"`
	// CatalogDigest is the OCI manifest digest of the published _catalog (OCI storage only). Compare it to
	// UpdateServer.status.catalogDigest to tell whether a server serves exactly this published catalog.
	// +optional
	CatalogDigest string `json:"catalogDigest,omitempty"`
	// SignedDigest is the published _catalog digest that carries a cosign signature referrer (OCI only). Empty =
	// unsigned. SignedAt is when it was signed. Together they confirm the mirror signs what it serves.
	// +optional
	SignedDigest string `json:"signedDigest,omitempty"`
	// +optional
	SignedAt *metav1.Time `json:"signedAt,omitempty"`
	// Channel is the lineage channel stamped in the published catalog (from the UpdateMirror's update-channel
	// label); empty until a run with that label has published.
	// +optional
	Channel string `json:"channel,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=updmir
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.status.lastRunMode`
// +kubebuilder:printcolumn:name="Updates",type=integer,JSONPath=`.status.softwareUpdates`
// +kubebuilder:printcolumn:name="LastSync",type=date,JSONPath=`.status.lastSync`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// UpdateMirror mirrors a selection of Microsoft updates into an S3 transit bucket (the internet-zone half of
// the airgap pipeline), for an UpdateServer in the isolated zone to serve.
type UpdateMirror struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   UpdateMirrorSpec   `json:"spec,omitempty"`
	Status UpdateMirrorStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// UpdateMirrorList contains a list of UpdateMirror.
type UpdateMirrorList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []UpdateMirror `json:"items"`
}

// ApprovedUpdate names one update to offer, by KB article number or by update GUID. Exactly one is set.
type ApprovedUpdate struct {
	// KB article number without the "KB" prefix (e.g. "5019081").
	// +optional
	KB string `json:"kb,omitempty"`
	// GUID of the update (the deployable bundle parent or its payload; the server adds the bundle partner).
	// +optional
	GUID string `json:"guid,omitempty"`
}

// ApprovalTarget selects which clients an approval applies to. The server offers updates strictly per Windows-update
// client-side targeting: a client reports its target group (the GPO-set "TargetGroup" registry value, sent as
// <targetGroupName> in SyncUpdates), and is offered only updates approved for that group. Nothing approved for
// a group means nothing is offered to it — the faithful Windows-update behavior (machines point at the server but deploy
// only approved updates). The operator never pushes the GPO; see the docs for the SambaGroupPolicy recipe.
type ApprovalTarget struct {
	// AllClients applies the approval to every target group (including the default "Unassigned" group).
	// +optional
	AllClients bool `json:"allClients,omitempty"`
	// TargetGroup is the Windows-update client-side-targeting group name this approval applies to (e.g. "Pilote"),
	// matching the client's GPO TargetGroup. Use successive groups (Test -> Pilote -> Production) for ring
	// promotion: approve for the next ring when the previous one has validated.
	// +optional
	TargetGroup string `json:"targetGroup,omitempty"`
}

// UpdateAutoApproveSpec approves updates by rule instead of an explicit list. The server expands the rule
// against its catalog, so updates matching it are approved as they arrive (no KB list to maintain).
type UpdateAutoApproveSpec struct {
	// Classifications auto-approves every software update belonging to these Windows update classifications
	// (e.g. "Critical Updates", "Security Updates"). Case-insensitive; standard classification names.
	// +optional
	Classifications []string `json:"classifications,omitempty"`
}

// UpdateApprovalSpec selects which updates an UpdateServer offers, to which clients.
type UpdateApprovalSpec struct {
	// ServerRef names the UpdateServer this approval drives, in the same namespace.
	ServerRef LocalRef `json:"serverRef"`
	// Updates are the explicitly approved updates.
	// +optional
	Updates []ApprovedUpdate `json:"updates,omitempty"`
	// Targets selects the clients. Empty means all clients of the server.
	// +optional
	Targets []ApprovalTarget `json:"targets,omitempty"`
	// AutoApprove approves updates by rule (classification) in addition to the explicit Updates list.
	// +optional
	AutoApprove *UpdateAutoApproveSpec `json:"autoApprove,omitempty"`
}

// UpdateApprovalStatus is the observed state of an UpdateApproval.
type UpdateApprovalStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Approved lists the updates resolved and handed to the server (human-readable).
	// +optional
	Approved []string `json:"approved,omitempty"`
	// Rejected lists the approved updates the server could not find in its mirror (e.g. a KB absent from the
	// store), so the UI can warn. Scraped from the server's /_status unresolved set.
	// +optional
	Rejected []string `json:"rejected,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=updappr
// +kubebuilder:printcolumn:name="Server",type=string,JSONPath=`.spec.serverRef.name`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// UpdateApproval selects which updates an UpdateServer offers, to which clients.
type UpdateApproval struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   UpdateApprovalSpec   `json:"spec,omitempty"`
	Status UpdateApprovalStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// UpdateApprovalList contains a list of UpdateApproval.
type UpdateApprovalList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []UpdateApproval `json:"items"`
}

func init() {
	registerTypes(&UpdateServer{}, &UpdateServerList{}, &UpdateMirror{}, &UpdateMirrorList{}, &UpdateApproval{}, &UpdateApprovalList{})
}
