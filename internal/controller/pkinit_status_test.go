package controller

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func mkPod(name string, s corev1.ContainerStatus) corev1.Pod {
	return corev1.Pod{
		Name:   name,
		Status: corev1.PodStatus{InitContainerStatuses: []corev1.ContainerStatus{s}},
	}
}

func TestKDCEnrollmentHealth(t *testing.T) {
	ok := corev1.ContainerStatus{Name: enrollKDCContainer, State: corev1.ContainerState{
		Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}}}
	crash := corev1.ContainerStatus{Name: enrollKDCContainer,
		State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1, Message: "sign KDC cert: 403 permission denied\n"}},
	}
	running := corev1.ContainerStatus{Name: enrollKDCContainer, State: corev1.ContainerState{
		Running: &corev1.ContainerStateRunning{}}}

	t.Run("enrolled", func(t *testing.T) {
		s, reason, _ := kdcEnrollmentHealth([]corev1.Pod{mkPod("corp-dc-0", ok)})
		if s != metav1.ConditionTrue || reason != "Enrolled" {
			t.Fatalf("got %s/%s, want True/Enrolled", s, reason)
		}
	})
	t.Run("failing surfaces the enroller error", func(t *testing.T) {
		s, reason, msg := kdcEnrollmentHealth([]corev1.Pod{mkPod("corp-dc-0", crash)})
		if s != metav1.ConditionFalse || reason != "EnrollmentFailing" {
			t.Fatalf("got %s/%s, want False/EnrollmentFailing", s, reason)
		}
		if !strings.Contains(msg, "403 permission denied") {
			t.Errorf("condition message does not carry the enroller's error: %q", msg)
		}
	})
	t.Run("still enrolling", func(t *testing.T) {
		s, _, _ := kdcEnrollmentHealth([]corev1.Pod{mkPod("corp-dc-0", running)})
		if s != metav1.ConditionUnknown {
			t.Fatalf("got %s, want Unknown", s)
		}
	})
}
