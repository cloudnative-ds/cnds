package resources

import (
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	ustore "github.com/cloudnative-ds/cnds/internal/updates/store"
)

// Mount layout inside the update-server pod. The metadata volume holds the upsync index store (store/) and the
// full-metadata dump (meta/); the content volume holds the signed payloads served under /content/.
const (
	// usMetricsPort serves /metrics (Prometheus) and /_status (JSON for the operator). Named "update-metrics" so
	// the cnds PodMonitor scrapes it; the operator scrapes /_status on the same port via the pod IP.
	usMetricsPort = 9100
)

// USMetricsPort is the port serving /metrics and /_status (scraped by the PodMonitor and the controller).
func USMetricsPort() int32 { return usMetricsPort }

// USSelectorLabels are the labels identifying an UpdateServer's pods (for the controller to find them).
func USSelectorLabels(us *sambav1.UpdateServer) map[string]string { return usLabels(us) }

// USName is the name shared by the UpdateServer's Deployment, Service and provisioned PVCs.
func USName(us *sambav1.UpdateServer) string { return "updsrv-" + us.Name }

// USApprovalsName is the ConfigMap holding the server's approval policy (approvals.json), mounted in update-server.
func USApprovalsName(us *sambav1.UpdateServer) string { return "updsrv-" + us.Name + "-approvals" }

// USApprovalsConfigMap renders the approval policy into a ConfigMap. The operator always creates it (even with
// no groups) so update-server runs in strict mode: nothing approved means nothing offered.
func USApprovalsConfigMap(us *sambav1.UpdateServer, ap *ustore.Approvals) *corev1.ConfigMap {
	if ap == nil {
		ap = &ustore.Approvals{Version: 1, Groups: map[string]ustore.GroupApproval{}}
	}
	data, _ := ap.Marshal()
	return &corev1.ConfigMap{
		Name: USApprovalsName(us), Namespace: us.Namespace, Labels: usLabels(us),
		Data: map[string]string{ustore.ApprovalsFile: string(data)},
	}
}

// USBucketClaimName is the ObjectBucketClaim name backing the server in S3 mode (its Secret + ConfigMap carry
// the same name). An existing claim is used as-is; otherwise the operator provisions "<name>-bucket".
func USBucketClaimName(us *sambav1.UpdateServer) string {
	if os := us.Spec.Storage.ObjectStorage; os != nil && os.ExistingClaim != "" {
		return os.ExistingClaim
	}
	return USName(us) + "-bucket"
}

// USBucketClaim builds the ObjectBucketClaim the operator provisions (when no existing claim is given), as an
// unstructured object (objectbucket.io/v1alpha1) so no extra typed dependency is pulled in.
func USBucketClaim(us *sambav1.UpdateServer) *unstructured.Unstructured {
	obc := &unstructured.Unstructured{}
	obc.SetAPIVersion("objectbucket.io/v1alpha1")
	obc.SetKind("ObjectBucketClaim")
	obc.SetName(USBucketClaimName(us))
	obc.SetNamespace(us.Namespace)
	obc.SetLabels(usLabels(us))
	spec := map[string]any{"generateBucketName": USName(us)}
	if bc := us.Spec.Storage.ObjectStorage.BucketClass; bc != "" {
		spec["storageClassName"] = bc
	}
	obc.Object["spec"] = spec
	return obc
}

// USLabels identify the server's objects.
func USLabels(us *sambav1.UpdateServer) string { return USName(us) }

func usLabels(us *sambav1.UpdateServer) map[string]string {
	return map[string]string{
		"app.kubernetes.io/name":       "updateserver",
		"app.kubernetes.io/instance":   us.Name,
		"app.kubernetes.io/managed-by": "cnds",
	}
}

// USPort is the port update-server listens on and the Service exposes (MS-WUSP convention: 8530).
func USPort(us *sambav1.UpdateServer) int32 {
	if us.Spec.Serve.Port != 0 {
		return us.Spec.Serve.Port
	}
	return 8530
}

func usServiceType(us *sambav1.UpdateServer) corev1.ServiceType {
	if us.Spec.Serve.ServiceType != "" {
		return us.Spec.Serve.ServiceType
	}
	return corev1.ServiceTypeLoadBalancer
}

// USEndpoint builds the client-facing base URL (the GPO WUServer value) from a resolved address and the port.
func USEndpoint(us *sambav1.UpdateServer, addr string) string {
	if addr == "" {
		return ""
	}
	return fmt.Sprintf("http://%s:%d", addr, USPort(us))
}

// USService is the client-facing Service whose address goes into the GPO WUServer.
func USService(us *sambav1.UpdateServer) *corev1.Service {
	port := USPort(us)
	return &corev1.Service{
		Name: USName(us), Namespace: us.Namespace, Labels: usLabels(us), Annotations: us.Spec.Serve.Annotations,
		Spec: corev1.ServiceSpec{
			Type:     usServiceType(us),
			Selector: usLabels(us),
			Ports:    []corev1.ServicePort{{Name: "http", Port: port, TargetPort: intstr.FromInt32(port), Protocol: corev1.ProtocolTCP}},
		},
	}
}

// ociAuthMount returns the OCI-registry flag fragment plus the volume/mount to authenticate when AuthSecretRef
// is set: a dockerconfigjson Secret mounted read-only at /etc/oci-auth. Shared by update-server (serving) and
// update-mirror (pushing). vol/mount are nil for an anonymous/PlainHTTP-only registry.
func ociAuthMount(oci *sambav1.UpdateOCIStorageSpec) (args []string, vol *corev1.Volume, mount *corev1.VolumeMount) {
	if oci.PlainHTTP {
		args = append(args, "--oci-plain-http")
	}
	if oci.AuthSecretRef != nil && oci.AuthSecretRef.Name != "" {
		args = append(args, "--oci-auth-file=/etc/oci-auth/.dockerconfigjson")
		vol = &corev1.Volume{Name: "oci-auth",
			Secret: &corev1.SecretVolumeSource{SecretName: oci.AuthSecretRef.Name}}
		mount = &corev1.VolumeMount{Name: "oci-auth", MountPath: "/etc/oci-auth", ReadOnly: true}
	}
	return
}

// ociCAMount returns the --oci-cacert flag plus the ConfigMap volume/mount when CACertRef is set (a private-CA
// registry), else nils. Shared by update-server and update-mirror.
func ociCAMount(oci *sambav1.UpdateOCIStorageSpec) (args []string, vol *corev1.Volume, mount *corev1.VolumeMount) {
	if oci.CACertRef != nil && oci.CACertRef.Name != "" {
		args = append(args, "--oci-cacert=/etc/oci-ca/ca.crt")
		vol = &corev1.Volume{Name: "oci-ca",
			ConfigMap: &corev1.ConfigMapVolumeSource{Name: oci.CACertRef.Name}}
		mount = &corev1.VolumeMount{Name: "oci-ca", MountPath: "/etc/oci-ca", ReadOnly: true}
	}
	return
}

// USDeployment runs update-server (from the operator image) for an UpdateServer. selfURL is the client-facing base URL
// (empty until the Service address is known — the controller re-renders once resolved). The approval policy is
// mounted as a ConfigMap at /etc/update-server/approvals.json (strict Windows client-side targeting): update-server offers each
// client only the updates approved for its target group.
func USDeployment(us *sambav1.UpdateServer, image, selfURL string) *appsv1.Deployment {
	port := USPort(us)
	args := []string{
		fmt.Sprintf("--addr=:%d", port),
		fmt.Sprintf("--metrics-addr=:%d", usMetricsPort),
	}
	var vols []corev1.Volume
	var mounts []corev1.VolumeMount
	var envFrom []corev1.EnvFromSource

	switch {
	case us.Spec.Storage.OCI != nil:
		// Airgap / OCI mode: serve the catalog + content straight from the registry (the isolated zone knows
		// only the registry — no S3, no PVC). Credentials via a mounted dockerconfigjson when given.
		oci := us.Spec.Storage.OCI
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
		// Supply-chain gate: verify the catalog's cosign signature (OCI 1.1 referrer) before serving.
		if vk := us.Spec.Serve.VerifyKeyRef; vk != nil && vk.Name != "" {
			args = append(args, "--verify-key=/etc/cosign-verify/cosign.pub")
			if us.Spec.Serve.RequireSignature {
				args = append(args, "--require-signature")
			}
			vols = append(vols, corev1.Volume{Name: "cosign-verify",
				Secret: &corev1.SecretVolumeSource{SecretName: vk.Name}})
			mounts = append(mounts, corev1.VolumeMount{Name: "cosign-verify", MountPath: "/etc/cosign-verify", ReadOnly: true})
		}
	case us.Spec.Storage.ObjectStorage != nil:
		// Airgap / S3 mode: the OBC's ConfigMap (BUCKET_HOST/NAME/PORT) + Secret (keys) as env switch update-server
		// into S3 mode (it reads the native store + content straight from the transit bucket). No PVCs.
		obc := USBucketClaimName(us)
		envFrom = []corev1.EnvFromSource{
			{ConfigMapRef: &corev1.ConfigMapEnvSource{Name: obc}},
			{SecretRef: &corev1.SecretEnvSource{Name: obc}},
		}
	}
	// No default: a store backend is OCI or ObjectStorage (the controller marks the UpdateServer Degraded if
	// neither is set). A local filesystem store exists only for the standalone CLI mirror, not as a CRD option.
	if selfURL != "" {
		args = append(args, "--self="+selfURL)
	}
	if us.Spec.Serve.IncludeSuperseded {
		args = append(args, "--include-superseded")
	}
	// Approval policy (strict targeting): mount the operator-rendered approvals.json at /etc/update-server (update-server's
	// default --approvals path). The ConfigMap always exists, so an UpdateServer with no approvals offers
	// nothing — the faithful Windows-update behavior.
	vols = append(vols, corev1.Volume{Name: "approvals",
		ConfigMap: &corev1.ConfigMapVolumeSource{Name: USApprovalsName(us)}})
	mounts = append(mounts, corev1.VolumeMount{Name: "approvals", MountPath: "/etc/update-server", ReadOnly: true})

	img := image
	if us.Spec.Image != "" {
		img = us.Spec.Image
	}

	return &appsv1.Deployment{
		Name: USName(us), Namespace: us.Namespace, Labels: usLabels(us),
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](1),
			Selector: &metav1.LabelSelector{MatchLabels: usLabels(us)},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: usLabels(us)},
				Spec: corev1.PodSpec{
					NodeSelector:                 us.Spec.Scheduling.NodeSelector,
					Affinity:                     us.Spec.Scheduling.Affinity,
					Tolerations:                  us.Spec.Scheduling.Tolerations,
					PriorityClassName:            effectivePriorityClass(us.Spec.Scheduling.PriorityClassName, PodTypeUpdateServer),
					RuntimeClassName:             effectiveRuntimeClass(us.Spec.Scheduling.RuntimeClassName, PodTypeUpdateServer),
					AutomountServiceAccountToken: new(false),
					SecurityContext:              &corev1.PodSecurityContext{RunAsNonRoot: new(true), FSGroup: ptr.To[int64](65532), SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
					Containers: []corev1.Container{{
						Name: "update-server", Image: img, Command: []string{"/update-server"}, Args: args, EnvFrom: envFrom,
						Ports: []corev1.ContainerPort{
							{Name: "http", ContainerPort: port, Protocol: corev1.ProtocolTCP},
							{Name: "update-metrics", ContainerPort: usMetricsPort, Protocol: corev1.ProtocolTCP},
						},
						Resources: effectiveResources(us.Spec.Resources, PodTypeUpdateServer),
						SecurityContext: &corev1.SecurityContext{
							AllowPrivilegeEscalation: new(false), RunAsNonRoot: new(true), RunAsUser: ptr.To[int64](65532),
							ReadOnlyRootFilesystem: new(true), Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{capAll}},
						},
						ReadinessProbe: &corev1.Probe{HTTPGet: &corev1.HTTPGetAction{Path: "/health", Port: intstr.FromInt32(port), Scheme: corev1.URISchemeHTTP}, PeriodSeconds: 5},
						VolumeMounts:   mounts,
					}},
					Volumes: vols,
				},
			},
		},
	}
}
