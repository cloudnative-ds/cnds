package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func ready(status metav1.ConditionStatus) []metav1.Condition {
	return []metav1.Condition{{Type: "Ready", Status: status, Reason: "Test", LastTransitionTime: metav1.Now()}}
}

func TestRecordAndForgetComponent(t *testing.T) {
	RecordComponent("fileserver", "ns1", "fs1", ready(metav1.ConditionTrue))
	RecordComponent("radius", "ns1", "r1", ready(metav1.ConditionFalse))

	// labels order: namespace, component, name
	if v := testutil.ToFloat64(componentReady.WithLabelValues("ns1", "fileserver", "fs1")); v != 1 {
		t.Errorf("fileserver ready gauge = %v, want 1", v)
	}
	if v := testutil.ToFloat64(componentReady.WithLabelValues("ns1", "radius", "r1")); v != 0 {
		t.Errorf("radius ready gauge = %v, want 0", v)
	}

	// A missing Ready condition counts as not-ready.
	RecordComponent("federation", "ns1", "f1", nil)
	if v := testutil.ToFloat64(componentReady.WithLabelValues("ns1", "federation", "f1")); v != 0 {
		t.Errorf("federation (no condition) ready gauge = %v, want 0", v)
	}

	// Forget drops the series entirely.
	ForgetComponent("fileserver", "ns1", "fs1")
	if n := testutil.CollectAndCount(componentReady); n != 2 {
		t.Errorf("after forgetting fileserver, %d component series remain, want 2 (radius + federation)", n)
	}

	// clean up so the shared registry does not leak into other tests
	ForgetComponent("radius", "ns1", "r1")
	ForgetComponent("federation", "ns1", "f1")
}
