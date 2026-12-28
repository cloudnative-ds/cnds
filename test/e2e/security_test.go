//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"testing"

	authzv1 "k8s.io/api/authorization/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

const operatorSA = "system:serviceaccount:" + operatorNamespace + ":cnds-controller-manager"

// can asks the API server whether the operator service account may perform an action (SubjectAccessReview).
func can(ctx context.Context, verb, group, resource, subresource, namespace string) (bool, error) {
	sar := &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
		User:   operatorSA,
		Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + operatorNamespace, "system:authenticated"},
		ResourceAttributes: &authzv1.ResourceAttributes{
			Namespace: namespace, Verb: verb, Group: group, Resource: resource, Subresource: subresource,
		},
	}}
	if err := env.Client.Create(ctx, sar); err != nil {
		return false, err
	}
	return sar.Status.Allowed, nil
}

// checkOperatorRBAC verifies the operator holds no cluster-wide right, cannot exec into
// any pod and cannot read any Secret, not even in the namespaces it manages.
func checkOperatorRBAC(t *testing.T, s *Suite) {
	type rule struct {
		verb, group, resource, sub, ns string
		allowed                        bool
	}
	rules := []rule{
		// Outside its namespaces: nothing.
		{"get", "", "secrets", "", "kube-system", false},
		{"list", "", "secrets", "", "kube-system", false},
		{"create", "", "pods", "exec", "kube-system", false},
		{"create", "", "pods", "", "default", false},
		{"list", "", "secrets", "", "", false}, // cluster-wide
		{"list", "", "pods", "", "", false},
		{"list", "", "nodes", "", "", false},
		// Inside a managed namespace: lifecycle only, no exec, no secret read.
		{"create", "", "pods", "", s.NS, true},
		{"delete", "", "pods", "", s.NS, true},
		{"create", "", "pods", "exec", s.NS, false},
		{"get", "", "secrets", "", s.NS, false},
		{"list", "", "secrets", "", s.NS, false},
		{"watch", "", "secrets", "", s.NS, false},
		{"create", "", "secrets", "", s.NS, true}, // generated bootstrap password, never read back
	}
	for _, r := range rules {
		ok, err := can(s.ctx, r.verb, r.group, r.resource, r.sub, r.ns)
		if err != nil {
			t.Fatalf("SubjectAccessReview: %v", err)
		}
		if ok != r.allowed {
			res := r.resource
			if r.sub != "" {
				res += "/" + r.sub
			}
			where := r.ns
			if where == "" {
				where = "<cluster>"
			}
			t.Errorf("%s %s in %s: allowed=%v, want %v", r.verb, res, where, ok, r.allowed)
		}
	}
	crbs := &rbacv1.ClusterRoleBindingList{}
	s.must(env.Client.List(s.ctx, crbs))
	for _, b := range crbs.Items {
		for _, sub := range b.Subjects {
			if sub.Kind == "ServiceAccount" && sub.Namespace == operatorNamespace {
				t.Errorf("ClusterRoleBinding %s binds the operator service account: %s", b.Name, fmt.Sprint(b.RoleRef))
			}
		}
	}
}
