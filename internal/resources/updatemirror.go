package resources

import (
	"strings"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// UMName is the name shared by the UpdateMirror's CronJob and its provisioned OBC.
// UpdateChannelLabel is the lineage label an operator reads off an UpdateMirror/UpdateServer to link a mirror to
// the server consuming its store (also read by the Headlamp UI). The mirror stamps its value into the published
// catalog so the link can be PROVEN from the signed artifact, not only declared on both CRs.
const UpdateChannelLabel = "cnds.dev/update-channel"

// UMJobServiceAccount is the static ServiceAccount the mirror CronJob runs as, so the Job can patch
// UpdateMirror.status.lastRun itself. The chart ships it + a Role (updatemirrors/status: patch) + RoleBinding
// per namespace; the operator mints no RBAC (it never gets roles/rolebindings: create).
const UMJobServiceAccount = "update-mirror-job"

func UMName(um *sambav1.UpdateMirror) string { return "updmir-" + um.Name }

func umLabels(um *sambav1.UpdateMirror) map[string]string {
	return map[string]string{
		"app.kubernetes.io/name":       "updatemirror",
		"app.kubernetes.io/instance":   um.Name,
		"app.kubernetes.io/managed-by": "cnds",
	}
}

// UMBucketClaimName is the ObjectBucketClaim the mirror writes to (an existing claim as-is, else provisioned).
func UMBucketClaimName(um *sambav1.UpdateMirror) string {
	if os := um.Spec.Storage.ObjectStorage; os != nil && os.ExistingClaim != "" {
		return os.ExistingClaim
	}
	return UMName(um) + "-bucket"
}

// UMBucketClaim builds the ObjectBucketClaim the operator provisions for the mirror when a BucketClass is given
// and no existing claim is referenced (unstructured objectbucket.io/v1alpha1).
func UMBucketClaim(um *sambav1.UpdateMirror) *unstructured.Unstructured {
	obc := &unstructured.Unstructured{}
	obc.SetAPIVersion("objectbucket.io/v1alpha1")
	obc.SetKind("ObjectBucketClaim")
	obc.SetName(UMBucketClaimName(um))
	obc.SetNamespace(um.Namespace)
	obc.SetLabels(umLabels(um))
	spec := map[string]any{"generateBucketName": UMName(um)}
	if os := um.Spec.Storage.ObjectStorage; os != nil && os.BucketClass != "" {
		spec["storageClassName"] = os.BucketClass
	}
	obc.Object["spec"] = spec
	return obc
}

// UMSchedule returns the mirror cron schedule (spec.upstream.schedule, default nightly 03:17).
func UMSchedule(um *sambav1.UpdateMirror) string {
	if s := um.Spec.Upstream.Schedule; s != "" {
		return s
	}
	return "17 3 * * *"
}

// UMCronJob builds the CronJob that mirrors the selection (products/classifications) from Microsoft DIRECTLY to
// the chosen destination — the S3 bucket OR the OCI registry, never one as a transit for the other. The server
// reads the same destination. Internet zone: needs egress to sws.update.microsoft.com; the Microsoft PKI root
// comes from spec.upstream.sslCertBundleRef (mounted, --ca-bundle). image is the dedicated update-mirror image.
func UMCronJob(um *sambav1.UpdateMirror, image string) *batchv1.CronJob {
	// The binary runs "run": pull from Microsoft, write straight to the destination (no S3 staging for OCI).
	args := []string{"run"}
	if p := strings.Join(um.Spec.Upstream.Products, ","); p != "" {
		args = append(args, "--products="+p)
	}
	if c := strings.Join(um.Spec.Upstream.Classifications, ","); c != "" {
		args = append(args, "--classifications="+c)
	}
	if r := um.Spec.Retention; r != nil && r.KeepSupersededFor != "" {
		args = append(args, "--keep-superseded-for="+r.KeepSupersededFor)
	}
	// Lineage: stamp the update-channel label (set by the human on the CR, read by the UI to link mirror↔server)
	// into the published catalog, so a server serving this store carries PROVEN provenance (inside the signed
	// _catalog), not just a matching label.
	if ch := um.Labels[UpdateChannelLabel]; ch != "" {
		args = append(args, "--update-channel="+ch)
	}
	var vols []corev1.Volume
	var mounts []corev1.VolumeMount
	if ref := um.Spec.Upstream.SSLCertBundleRef; ref != nil && ref.Name != "" {
		args = append(args, "--ca-bundle=/etc/ssl/ms/ca-bundle.pem")
		vols = append(vols, corev1.Volume{Name: "ms-ca",
			Secret: &corev1.SecretVolumeSource{SecretName: ref.Name, Optional: new(true)}})
		mounts = append(mounts, corev1.VolumeMount{Name: "ms-ca", MountPath: "/etc/ssl/ms", ReadOnly: true})
	}
	vols = append(vols, corev1.Volume{Name: "tmp", EmptyDir: &corev1.EmptyDirVolumeSource{}})
	mounts = append(mounts, corev1.VolumeMount{Name: "tmp", MountPath: "/tmp"})

	// Destination. OCI: stream straight into the registry (dockerconfigjson creds), no bucket. S3: the OBC's
	// env (BUCKET_* + keys) points the binary at the transit bucket the server also reads.
	var envFrom []corev1.EnvFromSource
	var env []corev1.EnvVar
	if oci := um.Spec.Storage.OCI; oci != nil {
		args = append(args, "--oci-repository="+oci.Repository)
		aArgs, aVol, aMount := ociAuthMount(oci)
		args = append(args, aArgs...)
		if aVol != nil {
			vols = append(vols, *aVol)
			mounts = append(mounts, *aMount)
		}
		cArgs, cVol, cMount := ociCAMount(oci)
		args = append(args, cArgs...)
		if cVol != nil {
			vols = append(vols, *cVol)
			mounts = append(mounts, *cMount)
		}
		// Signing (OCI only): mount the cosign private key as a file (no k8s:// → the mirror keeps no API
		// access) and pass the passphrase via COSIGN_PASSWORD from the same Secret.
		if sg := um.Spec.Signing; sg != nil && sg.KeyRef.Name != "" {
			args = append(args, "--sign-key=/etc/cosign/cosign.key")
			vols = append(vols, corev1.Volume{Name: "cosign-key",
				Secret: &corev1.SecretVolumeSource{SecretName: sg.KeyRef.Name}})
			mounts = append(mounts, corev1.VolumeMount{Name: "cosign-key", MountPath: "/etc/cosign", ReadOnly: true})
			env = append(env, corev1.EnvVar{Name: "COSIGN_PASSWORD", ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					Name: sg.KeyRef.Name,
					Key:  "cosign.password", Optional: new(true),
				},
			}})
		}
	} else {
		obc := UMBucketClaimName(um)
		envFrom = []corev1.EnvFromSource{
			{ConfigMapRef: &corev1.ConfigMapEnvSource{Name: obc}},
			{SecretRef: &corev1.SecretEnvSource{Name: obc}},
		}
	}
	// CR coordinates so the Job can patch UpdateMirror.status.lastRun itself (the operator never reads the
	// destination). It runs as the static update-mirror-job ServiceAccount, scoped to updatemirrors/status: patch.
	env = append(env,
		corev1.EnvVar{Name: "UPDATE_MIRROR_NAME", Value: um.Name},
		corev1.EnvVar{Name: "POD_NAMESPACE", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"}}},
	)
	return &batchv1.CronJob{
		Name: UMName(um), Namespace: um.Namespace, Labels: umLabels(um),
		Spec: batchv1.CronJobSpec{
			Schedule:          UMSchedule(um),
			ConcurrencyPolicy: batchv1.ForbidConcurrent,
			JobTemplate: batchv1.JobTemplateSpec{
				Spec: batchv1.JobSpec{
					BackoffLimit: ptr.To[int32](2),
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{Labels: umLabels(um)},
						Spec: corev1.PodSpec{
							RestartPolicy:                corev1.RestartPolicyNever,
							NodeSelector:                 um.Spec.Scheduling.NodeSelector,
							Affinity:                     um.Spec.Scheduling.Affinity,
							Tolerations:                  um.Spec.Scheduling.Tolerations,
							ServiceAccountName:           UMJobServiceAccount,
							AutomountServiceAccountToken: new(true),
							SecurityContext:              &corev1.PodSecurityContext{RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532), FSGroup: ptr.To[int64](65532), SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
							Containers: []corev1.Container{{
								Name: "mirror", Image: image, Command: []string{"/update-mirror"}, Args: args, EnvFrom: envFrom, Env: env,
								Resources: effectiveResources(um.Spec.Resources, PodTypeUpdateServer),
								SecurityContext: &corev1.SecurityContext{
									AllowPrivilegeEscalation: new(false), RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532),
									ReadOnlyRootFilesystem: new(true), Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
								},
								VolumeMounts: mounts,
							}},
							Volumes: vols,
						},
					},
				},
			},
		},
	}
}
