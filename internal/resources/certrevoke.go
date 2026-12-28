package resources

import (
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// RevokeJobName is the Job a SambaCertRevocation drives.
func RevokeJobName(cr *sambav1.SambaCertRevocation) string { return cr.Name + "-revoke" }

// RevokeLabels identify the revoke Job and its pod.
func RevokeLabels(cr *sambav1.SambaCertRevocation) map[string]string {
	return map[string]string{
		"app.kubernetes.io/name":      "samba-cert-revocation",
		"app.kubernetes.io/instance":  cr.Name,
		"app.kubernetes.io/component": "cert-revoke",
	}
}

// RevokeJob builds the one-shot Job that revokes cr.Spec.SerialNumber on the OpenBao PKI of enrollment ce. It
// runs the operator image in --revoke mode with the enrollment's revoke-scoped token mounted by the kubelet
// (the operator never reads it). On success OpenBao regenerates the CRL (auto_rebuild), so the
// cRLDistributionPoint already in the issued cert surfaces the revocation to clients.
//
// ce.Spec.OpenBao.RevokeTokenSecretRef must be set; the caller checks it and surfaces a clear condition
// otherwise, so this never produces a Job that would fail for a missing token.
func RevokeJob(cr *sambav1.SambaCertRevocation, ce *sambav1.SambaCertEnrollment, image string) *batchv1.Job {
	tokenKey := ce.Spec.OpenBao.RevokeTokenSecretRef.Key
	if tokenKey == "" {
		tokenKey = "token"
	}
	hardened := &corev1.SecurityContext{
		AllowPrivilegeEscalation: new(false), RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532),
		ReadOnlyRootFilesystem: new(true), Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
	}
	return &batchv1.Job{
		Name: RevokeJobName(cr), Namespace: cr.Namespace, Labels: RevokeLabels(cr),
		Spec: batchv1.JobSpec{
			BackoffLimit:            ptr.To[int32](3),
			TTLSecondsAfterFinished: ptr.To[int32](3600),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: RevokeLabels(cr)},
				Spec: corev1.PodSpec{
					RestartPolicy:                corev1.RestartPolicyNever,
					AutomountServiceAccountToken: new(false),
					// FSGroup 65532 so the token Secret (mounted 0440, owned root:root) is group-readable by the
					// non-root runtime user — without it the Job fails "open /bao/token: permission denied".
					SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: new(true), FSGroup: ptr.To[int64](65532), SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
					Containers: []corev1.Container{{
						Name: "revoke", Image: image, Command: []string{"/ces-server"},
						Args: []string{
							"--revoke",
							"--revoke-serial=" + cr.Spec.SerialNumber,
							"--bao-addr=" + ce.Spec.OpenBao.Address,
							"--bao-mount=" + ce.Spec.OpenBao.Mount,
							"--bao-token-file=/bao/" + tokenKey,
						},
						SecurityContext: hardened,
						VolumeMounts:    []corev1.VolumeMount{{Name: "bao", MountPath: "/bao", ReadOnly: true}},
					}},
					Volumes: []corev1.Volume{
						{Name: "bao", Secret: &corev1.SecretVolumeSource{SecretName: ce.Spec.OpenBao.RevokeTokenSecretRef.Name, DefaultMode: ptr.To[int32](0o440)}},
					},
				},
			},
		},
	}
}
