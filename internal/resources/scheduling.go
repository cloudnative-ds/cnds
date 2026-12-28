package resources

import (
	"fmt"
	"os"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

// Pod type keys for the operator-wide scheduling defaults (the Helm-rendered defaults ConfigMap keys).
const (
	PodTypeDC           = "dc"
	PodTypeFileServer   = "fileServer"
	PodTypeCES          = "ces"
	PodTypeRadius       = "radius"
	PodTypeGMSA         = "gmsa"
	PodTypeFederation   = "federation"
	PodTypeRODC         = "rodc"
	PodTypeUpdateServer = "updateServer"
)

// PodTypeDefault is the operator-wide default compute + scheduling for one kind of managed pod, applied under a
// CR's own spec. nodeSelector/affinity/tolerations stay per-CR (placement), so defaults cover only what makes
// sense cluster-wide: resources, priorityClassName and runtimeClassName (e.g. a Kata RuntimeClass).
type PodTypeDefault struct {
	Resources         corev1.ResourceRequirements `json:"resources,omitempty"`
	PriorityClassName string                      `json:"priorityClassName,omitempty"`
	RuntimeClassName  *string                     `json:"runtimeClassName,omitempty"`
}

// podDefaults holds the per-type defaults loaded once at operator startup from the Helm ConfigMap. Read-only
// after SetPodDefaults; nil/empty means "no defaults", so the effective* helpers return the CR's own values.
var podDefaults map[string]PodTypeDefault

// SetPodDefaults installs the per-type defaults (operator startup). A nil map clears them.
func SetPodDefaults(d map[string]PodTypeDefault) { podDefaults = d }

// LoadPodDefaults reads the per-type defaults from a YAML file — the Helm-rendered ConfigMap mounted into the
// operator — and installs them (map of pod type -> PodTypeDefault). A missing file is not an error (the chart
// may not define defaults); a malformed file is, so a bad values entry fails fast at startup.
func LoadPodDefaults(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var d map[string]PodTypeDefault
	if err := yaml.Unmarshal(b, &d); err != nil {
		return fmt.Errorf("pod defaults %s: %w", path, err)
	}
	SetPodDefaults(d)
	return nil
}

// effectiveResources returns the CR's resources when it sets any (the override wins AS A WHOLE — it may break
// Guaranteed QoS, which is the admin's deliberate choice), otherwise the pod type's default. Whole-block, not
// per-name: a partial per-name merge could pair a CR request with a default limit and yield limit < request,
// an invalid pod. The default ships requests == limits, so an un-overridden pod is Guaranteed.
func effectiveResources(cr corev1.ResourceRequirements, podType string) corev1.ResourceRequirements {
	if hasResources(cr) {
		return cr
	}
	return podDefaults[podType].Resources
}

// effectivePriorityClass returns the CR's priorityClassName, or the pod type's default when the CR leaves it unset.
func effectivePriorityClass(cr, podType string) string {
	if cr != "" {
		return cr
	}
	return podDefaults[podType].PriorityClassName
}

// effectiveRuntimeClass returns the CR's runtimeClassName, or the pod type's default when the CR leaves it unset.
func effectiveRuntimeClass(cr *string, podType string) *string {
	if cr != nil {
		return cr
	}
	return podDefaults[podType].RuntimeClassName
}
