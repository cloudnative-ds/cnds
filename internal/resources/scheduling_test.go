package resources

import (
	"os"
	"path/filepath"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// LoadPodDefaults parses the Helm-rendered defaults.yaml (the chart's podDefaults values) into the per-type
// map; a missing file is not an error.
func TestLoadPodDefaults(t *testing.T) {
	t.Cleanup(func() { SetPodDefaults(nil) })
	dir := t.TempDir()
	path := filepath.Join(dir, "defaults.yaml")
	if err := os.WriteFile(path, []byte("dc:\n  resources:\n    requests: {cpu: 250m, memory: 256Mi}\n  runtimeClassName: kata\nfileServer:\n  priorityClassName: samba-fs\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := LoadPodDefaults(path); err != nil {
		t.Fatal(err)
	}
	if q := podDefaults[PodTypeDC].Resources.Requests[corev1.ResourceMemory]; q.String() != "256Mi" {
		t.Errorf("dc memory default = %s, want 256Mi", q.String())
	}
	if rc := podDefaults[PodTypeDC].RuntimeClassName; rc == nil || *rc != "kata" {
		t.Errorf("dc runtimeClassName = %v, want kata", rc)
	}
	if podDefaults[PodTypeFileServer].PriorityClassName != "samba-fs" {
		t.Errorf("fileServer priorityClassName = %q, want samba-fs", podDefaults[PodTypeFileServer].PriorityClassName)
	}
	// A missing file installs nothing and does not error.
	SetPodDefaults(nil)
	if err := LoadPodDefaults(filepath.Join(dir, "absent.yaml")); err != nil {
		t.Errorf("missing file should not error: %v", err)
	}
}

func TestSchedulingDefaults(t *testing.T) {
	t.Cleanup(func() { SetPodDefaults(nil) })
	kata := "kata"
	SetPodDefaults(map[string]PodTypeDefault{
		PodTypeDC: {
			Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{
				corev1.ResourceMemory: resource.MustParse("256Mi"),
				corev1.ResourceCPU:    resource.MustParse("250m"),
			}},
			PriorityClassName: "samba-dc",
			RuntimeClassName:  &kata,
		},
	})

	// No CR value → the pod type's default applies.
	if got := effectivePriorityClass("", PodTypeDC); got != "samba-dc" {
		t.Errorf("priorityClass default = %q, want samba-dc", got)
	}
	if got := effectiveRuntimeClass(nil, PodTypeDC); got == nil || *got != "kata" {
		t.Errorf("runtimeClass default = %v, want kata", got)
	}
	// A CR value always wins over the default.
	if got := effectivePriorityClass("mine", PodTypeDC); got != "mine" {
		t.Errorf("CR priorityClass should win, got %q", got)
	}
	runc := "runc"
	if got := effectiveRuntimeClass(&runc, PodTypeDC); got == nil || *got != "runc" {
		t.Errorf("CR runtimeClass should win, got %v", got)
	}

	// A CR that sets resources wins AS A WHOLE (whole-block, no per-name fill from the default — that could
	// pair a CR request with a default limit and make limit < request).
	cr := corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("512Mi")}}
	eff := effectiveResources(cr, PodTypeDC)
	if q := eff.Requests[corev1.ResourceMemory]; q.String() != "512Mi" {
		t.Errorf("CR memory should win, got %s", q.String())
	}
	if _, ok := eff.Requests[corev1.ResourceCPU]; ok {
		t.Error("whole-block override: the default CPU must NOT be merged into a CR that sets resources")
	}
	// No CR resources → the default (which ships requests == limits for Guaranteed QoS).
	if q := effectiveResources(corev1.ResourceRequirements{}, PodTypeDC).Requests[corev1.ResourceMemory]; q.String() != "256Mi" {
		t.Errorf("default memory = %s, want 256Mi", q.String())
	}

	// A pod type with no default → the CR passes through; empty on both sides is nil (BestEffort).
	if got := effectiveResources(corev1.ResourceRequirements{}, "unknown"); got.Requests != nil || got.Limits != nil {
		t.Errorf("no default + empty CR should yield nil resources, got %+v", got)
	}
	if got := effectivePriorityClass("", "unknown"); got != "" {
		t.Errorf("no default priorityClass should be empty, got %q", got)
	}
}
