package controller

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestKitGroupAllowed guards S-06: only cnds custom resources may be re-applied from a restore kit.
func TestKitGroupAllowed(t *testing.T) {
	grp := sambav1.GroupVersion.Group
	cases := []struct {
		name       string
		apiVersion string
		kind       string
		want       bool
	}{
		{"samba user", grp + "/v1alpha1", "SambaUser", true},
		{"samba group policy", grp + "/v1alpha1", "SambaGroupPolicy", true},
		{"core secret", "v1", "Secret", false},
		{"rbac rolebinding", "rbac.authorization.k8s.io/v1", "RoleBinding", false},
		{"apps deployment", "apps/v1", "Deployment", false},
		{"look-alike group", "cnds.dev.evil.test/v1", "SambaUser", false},
	}
	for _, c := range cases {
		u := &unstructured.Unstructured{}
		u.SetAPIVersion(c.apiVersion)
		u.SetKind(c.kind)
		if got := kitGroupAllowed(u); got != c.want {
			t.Errorf("%s: kitGroupAllowed(%s %s)=%v, want %v", c.name, c.apiVersion, c.kind, got, c.want)
		}
	}
}
