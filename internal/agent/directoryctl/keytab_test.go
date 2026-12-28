package directoryctl

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TestSecretOwnedBy covers the S-03 safety gate: writeKeytabSecret must overwrite a Secret ONLY when it
// carries cnds's management label AND an ownerReference (matched by UID) to the requesting resource.
func TestSecretOwnedBy(t *testing.T) {
	owner := metav1.OwnerReference{Kind: "SambaUser", Name: "fedbind", UID: "uid-1"}
	managed := map[string]string{"app.kubernetes.io/managed-by": "cnds"}

	sec := func(labels map[string]string, refs ...metav1.OwnerReference) *corev1.Secret {
		return &corev1.Secret{Labels: labels, OwnerReferences: refs}
	}

	cases := map[string]struct {
		s    *corev1.Secret
		want bool
	}{
		"owned":            {sec(managed, owner), true},
		"no label":         {sec(nil, owner), false},
		"wrong managed-by": {sec(map[string]string{"app.kubernetes.io/managed-by": "someone-else"}, owner), false},
		"no owner ref":     {sec(managed), false},
		"wrong owner uid":  {sec(managed, metav1.OwnerReference{Kind: "SambaUser", Name: "fedbind", UID: "uid-2"}), false},
		"wrong owner kind": {sec(managed, metav1.OwnerReference{Kind: "SambaDomain", Name: "fedbind", UID: "uid-1"}), false},
		"right uid among many": {sec(managed,
			metav1.OwnerReference{Kind: "ReplicaSet", Name: "x", UID: "other"}, owner), true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := secretOwnedBy(tc.s, owner); got != tc.want {
				t.Fatalf("secretOwnedBy = %v, want %v", got, tc.want)
			}
		})
	}
}
