package controller

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

const enrollKDCContainer = "enroll-kdc"

// kdcEnrollmentHealth inspects the enroll-kdc init container across the domain's DC pods and returns the
// KDCCertificate condition: False with the enroller's own error the moment it crash-loops (so a bad
// caIssuance surfaces on the SambaDomain, not only as a DC stuck in Init), True once a DC has enrolled,
// Unknown while the first enrollment is still running.
func kdcEnrollmentHealth(pods []corev1.Pod) (metav1.ConditionStatus, string, string) {
	enrolled := false
	for i := range pods {
		p := &pods[i]
		for _, s := range p.Status.InitContainerStatuses {
			if s.Name != enrollKDCContainer {
				continue
			}
			if t := s.State.Terminated; t != nil && t.ExitCode == 0 {
				enrolled = true
				continue
			}
			if w := s.State.Waiting; w != nil && (strings.Contains(w.Reason, "CrashLoop") || strings.Contains(w.Reason, "Error")) {
				return metav1.ConditionFalse, "EnrollmentFailing",
					fmt.Sprintf("DC %s: KDC certificate enrollment failing (%s): %s", p.Name, w.Reason, lastEnrollError(s))
			}
			if t := s.State.Terminated; t != nil && t.ExitCode != 0 {
				return metav1.ConditionFalse, "EnrollmentFailing",
					fmt.Sprintf("DC %s: KDC certificate enrollment exited %d: %s", p.Name, t.ExitCode, strings.TrimSpace(t.Message))
			}
		}
	}
	if enrolled {
		return metav1.ConditionTrue, "Enrolled", "the KDC certificate is enrolled from the configured PKI"
	}
	return metav1.ConditionUnknown, "Enrolling", "waiting for the KDC certificate enrollment to complete"
}

// lastEnrollError prefers the enroller's last termination message (surfaced via the init container's
// terminationMessagePolicy FallbackToLogsOnError) over the generic waiting message.
func lastEnrollError(s corev1.ContainerStatus) string {
	if t := s.LastTerminationState.Terminated; t != nil && strings.TrimSpace(t.Message) != "" {
		return strings.TrimSpace(t.Message)
	}
	if s.State.Waiting != nil {
		return strings.TrimSpace(s.State.Waiting.Message)
	}
	return ""
}

// reconcileKDCCertCondition sets (or clears) the KDCCertificate condition for a domain that enrolls its KDC
// certificate from a PKI (spec.pkinit.caIssuance). Clearing it when caIssuance is unset keeps a stale
// condition from lingering after the feature is turned off.
func (r *SambaDomainReconciler) reconcileKDCCertCondition(ctx context.Context, d *sambav1.SambaDomain) error {
	if d.Spec.PKINIT == nil || !d.Spec.PKINIT.Enabled || d.Spec.PKINIT.CAIssuance == nil {
		meta.RemoveStatusCondition(&d.Status.Conditions, sambav1.ConditionKDCCertificate)
		return nil
	}
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(d.Namespace), client.MatchingLabels{
		resources.LabelDomain: d.Name, resources.LabelRole: "dc",
	}); err != nil {
		return err
	}
	st, reason, msg := kdcEnrollmentHealth(pods.Items)
	r.setCondition(d, sambav1.ConditionKDCCertificate, st, reason, msg)
	return nil
}
