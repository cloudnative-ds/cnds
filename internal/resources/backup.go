package resources

import (
	"fmt"
	"maps"
	"strings"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// s3UploaderImage runs `aws s3 cp`/`aws s3 ...` in the backup upload and restore pull containers — it sees
// the S3 credentials and the full directory archive, so it must be pinned (supply chain, S-12). Default is a
// version-pinned public image; the deployment overrides it (CNDS_S3_UPLOADER_IMAGE from the chart value
// image.s3Uploader) so an operator can pin a digest. Set once at startup via SetS3UploaderImage.
var s3UploaderImage = "public.ecr.aws/aws-cli/aws-cli:2.31.19@sha256:67d5cb702390c970b848af27bae1dd93672d677cc93510472f9b3feea2677f0c"

// SetS3UploaderImage overrides the S3 uploader/pull image at operator startup (ignored when empty).
func SetS3UploaderImage(img string) {
	if img != "" {
		s3UploaderImage = img
	}
}

// uploadScript pushes whatever the backup produced to S3 (optionally to a custom endpoint): the DC archive
// (when FILE is set) and/or the restore kit's YAML files (when MANIFESTS_FILE / RESTORE_FILE are set).
const uploadScript = `set -eu
up() {
  if [ -n "${ENDPOINT:-}" ]; then
    aws s3 cp "$1" "s3://$BUCKET/$2" --region "$REGION" --endpoint-url "$ENDPOINT"
  else
    aws s3 cp "$1" "s3://$BUCKET/$2" --region "$REGION"
  fi
  echo "uploaded: s3://$BUCKET/$2"
}
[ -n "${FILE:-}" ] && up "/backup/$FILE" "$KEY"
[ -n "${MANIFESTS_FILE:-}" ] && up "/kit/$MANIFESTS_FILE" "$MANIFESTS_KEY"
[ -n "${RESTORE_FILE:-}" ] && up "/kit/$RESTORE_FILE" "$RESTORE_KEY"
true`

// stageKitScript copies the restore kit's YAML files onto the backup PVC (the no-S3 sink), next to the
// archive. The kit comes from a mounted ConfigMap.
const stageKitScript = `set -eu
cp "/kit/$MANIFESTS_FILE" "/backup/$MANIFESTS_FILE"
[ -n "${RESTORE_FILE:-}" ] && cp "/kit/$RESTORE_FILE" "/backup/$RESTORE_FILE"
ls -l /backup`

// S3RestoreInputs are the values the restore pull init container needs to fetch an archive from S3.
type S3RestoreInputs struct {
	Bucket, Key, Region, Endpoint, CredentialsSecret string
}

// downloadScript pulls the archive from S3 into the restore volume (mirror of uploadScript).
const downloadScript = `set -eu
src="s3://$BUCKET/$KEY"
if [ -n "${ENDPOINT:-}" ]; then
  aws s3 cp "$src" "/restore/$FILE" --region "$REGION" --endpoint-url "$ENDPOINT"
else
  aws s3 cp "$src" "/restore/$FILE" --region "$REGION"
fi
echo "fetched: $src"`

// restorePullContainer fetches a backup archive from S3 into the shared "restore" emptyDir before the
// bootstrap DC restores from it. Credentials come from the referenced Secret as env; the operator never
// reads them. Runs unprivileged like the DC's install-agent init container.
func restorePullContainer(s3 *S3RestoreInputs, fileName string) corev1.Container {
	secretRef := func(k string) *corev1.EnvVarSource {
		return &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			Name: s3.CredentialsSecret, Key: k}}
	}
	return corev1.Container{
		Name:    "restore-pull",
		Image:   s3UploaderImage,
		Command: []string{"/bin/sh", "-c", downloadScript},
		Env: []corev1.EnvVar{
			{Name: "BUCKET", Value: s3.Bucket}, {Name: "KEY", Value: s3.Key}, {Name: "FILE", Value: fileName},
			{Name: "REGION", Value: s3.Region}, {Name: "ENDPOINT", Value: s3.Endpoint},
			{Name: "AWS_ACCESS_KEY_ID", ValueFrom: secretRef("AWS_ACCESS_KEY_ID")},
			{Name: "AWS_SECRET_ACCESS_KEY", ValueFrom: secretRef("AWS_SECRET_ACCESS_KEY")},
		},
		VolumeMounts: []corev1.VolumeMount{{Name: "restore", MountPath: "/restore"}},
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: new(false), RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532),
			Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
		},
	}
}

// KitManifestsFile derives the restore kit's manifests file name from a DC archive file/key: the backup
// writes the archive as "<name>.tar.bz2" and the manifests as "<name>-manifests.yaml" next to it (same S3
// prefix / same PVC dir), so stripping ".tar.bz2" and appending "-manifests.yaml" yields the manifests.
func KitManifestsFile(archive string) string {
	return strings.TrimSuffix(archive, ".tar.bz2") + "-manifests.yaml"
}

// fetchKitS3Script streams the restore kit's manifests from S3 to stdout (stderr muted so the pod log is
// exactly the YAML — the operator reads it from the Job's log, never S3 itself). The caller
// passes the manifests object key in KEY.
const fetchKitS3Script = `set -eu
src="s3://$BUCKET/$KEY"
if [ -n "${ENDPOINT:-}" ]; then
  aws s3 cp "$src" - --region "$REGION" --endpoint-url "$ENDPOINT" 2>/dev/null
else
  aws s3 cp "$src" - --region "$REGION" 2>/dev/null
fi`

// fetchKitPVCScript cats the staged manifests from the PVC to stdout.
const fetchKitPVCScript = `set -eu
cat "/pvc/$FILE"`

// FetchKitJobName is the Job a non-backupRef restore runs to surface the kit manifests in-cluster.
func FetchKitJobName(restoreName string) string { return restoreName + "-fetchkit" }

// FetchKitJob pulls the restore kit's manifests (fromS3 or fromPVC) and streams them to stdout, so the
// SambaDomainRestore controller can read them from the Job's log and materialise an in-cluster kit
// ConfigMap — without the operator ever touching the S3 credentials or the PVC. Exactly one
// of s3 / (pvcClaim+pvcFile) is set. manifestsRef is the S3 object key (s3) or the file name on the PVC.
func FetchKitJob(restoreName, namespace string, s3 *S3RestoreInputs, pvcClaim, pvcFile, manifestsRef string) *batchv1.Job {
	labels := map[string]string{LabelManagedBy: ManagedBy, LabelRestore: restoreName}
	nonRoot := &corev1.SecurityContext{
		AllowPrivilegeEscalation: new(false), RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532),
		Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
	}
	var ctr corev1.Container
	var volumes []corev1.Volume
	if s3 != nil {
		secretRef := func(k string) *corev1.EnvVarSource {
			return &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				Name: s3.CredentialsSecret, Key: k}}
		}
		ctr = corev1.Container{
			Name: "fetch-kit", Image: s3UploaderImage, Command: []string{"/bin/sh", "-c", fetchKitS3Script},
			Env: []corev1.EnvVar{
				{Name: "BUCKET", Value: s3.Bucket}, {Name: "KEY", Value: manifestsRef},
				{Name: "REGION", Value: s3.Region}, {Name: "ENDPOINT", Value: s3.Endpoint},
				{Name: "AWS_ACCESS_KEY_ID", ValueFrom: secretRef("AWS_ACCESS_KEY_ID")},
				{Name: "AWS_SECRET_ACCESS_KEY", ValueFrom: secretRef("AWS_SECRET_ACCESS_KEY")},
			},
			SecurityContext: nonRoot,
		}
	} else {
		volumes = append(volumes, corev1.Volume{Name: "pvc",
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: pvcClaim, ReadOnly: true}})
		ctr = corev1.Container{
			Name: "fetch-kit", Image: s3UploaderImage, Command: []string{"/bin/sh", "-c", fetchKitPVCScript},
			Env:             []corev1.EnvVar{{Name: "FILE", Value: manifestsRef}},
			VolumeMounts:    []corev1.VolumeMount{{Name: "pvc", MountPath: "/pvc", ReadOnly: true}},
			SecurityContext: nonRoot,
		}
	}
	return &batchv1.Job{
		Name: FetchKitJobName(restoreName), Namespace: namespace, Labels: labels,
		Spec: batchv1.JobSpec{
			BackoffLimit:            ptr.To[int32](2),
			TTLSecondsAfterFinished: ptr.To[int32](3600),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					RestartPolicy:                corev1.RestartPolicyNever,
					AutomountServiceAccountToken: new(false),
					SecurityContext:              &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
					Volumes:                      volumes,
					Containers:                   []corev1.Container{ctr},
				},
			},
		},
	}
}

// BackupClaimName is the PVC holding a backup's archive.
func BackupClaimName(b *sambav1.SambaDomainBackup) string {
	if b.Spec.ExistingClaimName != "" {
		return b.Spec.ExistingClaimName
	}
	return b.Name + "-backup"
}

// BackupFileName is the deterministic archive name within the volume.
func BackupFileName(b *sambav1.SambaDomainBackup) string { return b.Name + ".tar.bz2" }

func BackupJobName(b *sambav1.SambaDomainBackup) string { return b.Name + "-backup" }

// s3Key joins the storage-target prefix and a file name into an S3 object key.
func s3Key(st *sambav1.S3Target, file string) string {
	if st == nil {
		return file
	}
	if p := strings.TrimSuffix(st.Prefix, "/"); p != "" {
		return p + "/" + file
	}
	return file
}

// BackupS3Key is the S3 object key of the DC archive.
func BackupS3Key(b *sambav1.SambaDomainBackup) string {
	return s3Key(b.Spec.StorageTarget, BackupFileName(b))
}

// Restore-kit object names: the manifests bundle and the ready-to-apply restore domain.
func KitManifestsFileName(b *sambav1.SambaDomainBackup) string { return b.Name + "-manifests.yaml" }
func KitRestoreFileName(b *sambav1.SambaDomainBackup) string   { return b.Name + "-restore.yaml" }
func KitConfigMapName(b *sambav1.SambaDomainBackup) string     { return b.Name + "-kit" }

// KitConfigMap holds the neat'd domain manifests (and, when Data is also backed up, the ready-to-apply
// restore domain) that the operator gathered. The backup Job mounts it to upload the files to S3 or stage
// them on the PVC; the operator never handles the S3 credentials.
func KitConfigMap(b *sambav1.SambaDomainBackup, manifestsYAML, restoreYAML string) *corev1.ConfigMap {
	data := map[string]string{KitManifestsFileName(b): manifestsYAML}
	if restoreYAML != "" {
		data[KitRestoreFileName(b)] = restoreYAML
	}
	return &corev1.ConfigMap{
		Name: KitConfigMapName(b), Namespace: b.Namespace,
		Labels: map[string]string{LabelManagedBy: ManagedBy, "cnds.dev/backup": b.Name},
		Data:   data,
	}
}

// BackupPVC is the volume that receives the archive.
func BackupPVC(b *sambav1.SambaDomainBackup) *corev1.PersistentVolumeClaim {
	size := b.Spec.Storage.Size
	if size.IsZero() {
		size = sambav1.DefaultShareSize
	}
	meta := metav1.ObjectMeta{Name: BackupClaimName(b), Namespace: b.Namespace,
		Labels: map[string]string{LabelManagedBy: ManagedBy, "cnds.dev/backup": b.Name}}
	if len(b.Spec.Storage.Annotations) > 0 {
		meta.Annotations = maps.Clone(b.Spec.Storage.Annotations)
	}
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: meta,
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			StorageClassName: b.Spec.Storage.StorageClassName,
			Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: size}},
		},
	}
}

// backupScript runs `samba-tool domain backup online` over Kerberos (NTLM is blocked), then moves the
// produced archive to a deterministic name. The admin password is read from a mounted file, never a flag.
const backupScript = `set -eu
printf '[libdefaults]\n default_realm = %s\n dns_lookup_kdc = true\n rdns = false\n' "$REALM" > /etc/krb5.conf
export KRB5CCNAME=/tmp/cc
kinit "$ADMIN_USER" < /etc/cnds/bootstrap/password >/dev/null
rm -f /backup/%s
tmp=$(mktemp -d /backup/.wip-XXXXXX)
samba-tool domain backup online --server="$DC_FQDN" --targetdir="$tmp" --use-kerberos=required
mv "$tmp"/samba-backup-*.tar.bz2 /backup/%s
rm -rf "$tmp"
echo "backup written: %s"`

// BackupJobNeedsPVC reports whether the backup needs an archive PVC: for the DC Data, or to stage the
// restore kit when there is no S3 target to upload it to.
func BackupJobNeedsPVC(b *sambav1.SambaDomainBackup) bool {
	return b.Includes(sambav1.BackupData) || (b.Includes(sambav1.BackupManifests) && b.Spec.StorageTarget == nil)
}

// BackupJob runs the backup once. spec.include drives it: a `backup` step (samba-tool, needs the admin
// password like the DC bootstrap) captures Data; the restore kit (Manifests) is uploaded to S3 or staged
// on the PVC. With an S3 target the `upload` container pushes whatever was produced; the credentials
// Secret is only referenced (env), never read by the operator.
func BackupJob(b *sambav1.SambaDomainBackup, d *sambav1.SambaDomain, image, dcFQDN string, affinity *corev1.Affinity, dcAddress string) *batchv1.Job {
	data := b.Includes(sambav1.BackupData)
	manifests := b.Includes(sambav1.BackupManifests)
	st := b.Spec.StorageTarget
	s3 := st != nil
	file := BackupFileName(b)
	labels := map[string]string{LabelManagedBy: ManagedBy, "cnds.dev/backup": b.Name}
	nonRoot := &corev1.SecurityContext{AllowPrivilegeEscalation: new(false),
		Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}}}

	var volumes []corev1.Volume
	if BackupJobNeedsPVC(b) {
		volumes = append(volumes, corev1.Volume{Name: "backup",
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: BackupClaimName(b)}})
	}
	if data {
		volumes = append(volumes, corev1.Volume{Name: "bootstrap", Secret: &corev1.SecretVolumeSource{
			SecretName: AdminSecretName(d), DefaultMode: ptr.To[int32](0o400),
			Items: []corev1.KeyToPath{{Key: AdminSecretKey(d), Path: "password"}}}})
	}
	if manifests {
		volumes = append(volumes, corev1.Volume{Name: "kit",
			ConfigMap: &corev1.ConfigMapVolumeSource{Name: KitConfigMapName(b)}})
	}

	// Data: the samba-tool backup container (writes /backup/<archive>).
	backupCtr := corev1.Container{
		Name:    "backup",
		Image:   image,
		Command: []string{"sh", "-c", fmt.Sprintf(backupScript, d.Spec.Realm, file, file, file)},
		Env: []corev1.EnvVar{
			{Name: "REALM", Value: d.Spec.Realm}, {Name: "DC_FQDN", Value: dcFQDN}, {Name: "ADMIN_USER", Value: "Administrator@" + d.Spec.Realm},
		},
		SecurityContext: &corev1.SecurityContext{AllowPrivilegeEscalation: new(false),
			Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}, Add: []corev1.Capability{"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"}}},
		VolumeMounts: []corev1.VolumeMount{
			{Name: "backup", MountPath: "/backup"},
			{Name: "bootstrap", MountPath: "/etc/cnds/bootstrap", ReadOnly: true},
		},
	}

	var initCtrs, mainCtrs []corev1.Container
	if s3 {
		secretRef := func(k string) *corev1.EnvVarSource {
			return &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				Name: st.CredentialsSecretRef.Name, Key: k}}
		}
		upEnv := []corev1.EnvVar{
			{Name: "BUCKET", Value: st.Bucket}, {Name: "REGION", Value: st.Region}, {Name: "ENDPOINT", Value: st.Endpoint},
			{Name: "AWS_ACCESS_KEY_ID", ValueFrom: secretRef("AWS_ACCESS_KEY_ID")},
			{Name: "AWS_SECRET_ACCESS_KEY", ValueFrom: secretRef("AWS_SECRET_ACCESS_KEY")},
		}
		var upMounts []corev1.VolumeMount
		if data {
			upEnv = append(upEnv, corev1.EnvVar{Name: "FILE", Value: file}, corev1.EnvVar{Name: "KEY", Value: BackupS3Key(b)})
			upMounts = append(upMounts, corev1.VolumeMount{Name: "backup", MountPath: "/backup"})
			initCtrs = append(initCtrs, backupCtr) // produce the archive before uploading
		}
		if manifests {
			upEnv = append(upEnv,
				corev1.EnvVar{Name: "MANIFESTS_FILE", Value: KitManifestsFileName(b)},
				corev1.EnvVar{Name: "MANIFESTS_KEY", Value: s3Key(st, KitManifestsFileName(b))})
			if data {
				upEnv = append(upEnv,
					corev1.EnvVar{Name: "RESTORE_FILE", Value: KitRestoreFileName(b)},
					corev1.EnvVar{Name: "RESTORE_KEY", Value: s3Key(st, KitRestoreFileName(b))})
			}
			upMounts = append(upMounts, corev1.VolumeMount{Name: "kit", MountPath: "/kit"})
		}
		mainCtrs = []corev1.Container{{
			Name: "upload", Image: s3UploaderImage, Command: []string{"/bin/sh", "-c", uploadScript},
			Env: upEnv, SecurityContext: nonRoot, VolumeMounts: upMounts,
		}}
	} else {
		// No S3: the archive (Data) and/or the staged kit (Manifests) stay on the PVC.
		kitEnv := []corev1.EnvVar{{Name: "MANIFESTS_FILE", Value: KitManifestsFileName(b)}}
		if data {
			kitEnv = append(kitEnv, corev1.EnvVar{Name: "RESTORE_FILE", Value: KitRestoreFileName(b)})
		}
		stageCtr := corev1.Container{
			Name: "stage-kit", Image: s3UploaderImage, Command: []string{"/bin/sh", "-c", stageKitScript},
			Env: kitEnv, SecurityContext: nonRoot,
			VolumeMounts: []corev1.VolumeMount{{Name: "backup", MountPath: "/backup"}, {Name: "kit", MountPath: "/kit"}},
		}
		switch {
		case data && manifests:
			initCtrs = []corev1.Container{backupCtr}
			mainCtrs = []corev1.Container{stageCtr}
		case data:
			mainCtrs = []corev1.Container{backupCtr}
		default: // manifests only
			mainCtrs = []corev1.Container{stageCtr}
		}
	}

	podSpec := corev1.PodSpec{
		RestartPolicy:                corev1.RestartPolicyNever,
		Affinity:                     affinity,
		AutomountServiceAccountToken: new(false),
		SecurityContext:              &corev1.PodSecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
		Volumes:                      volumes,
		InitContainers:               initCtrs,
		Containers:                   mainCtrs,
	}
	if data { // samba-tool resolves and reaches the DC through its own DNS
		podSpec.DNSPolicy = corev1.DNSNone
		podSpec.DNSConfig = &corev1.PodDNSConfig{Nameservers: []string{dcAddress}, Searches: []string{Zone(d)}}
	}

	return &batchv1.Job{
		Name: BackupJobName(b), Namespace: b.Namespace, Labels: labels,
		Spec: batchv1.JobSpec{
			BackoffLimit:            ptr.To[int32](4),
			TTLSecondsAfterFinished: ptr.To[int32](3600),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec:       podSpec,
			},
		},
	}
}
