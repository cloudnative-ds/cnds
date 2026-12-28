package controller

import (
	"context"
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestBuildApprovalsAutoApprove locks #3 on the operator side: buildApprovals hands the autoApprove
// classification names to the right target groups (for the server to expand), alongside the explicit updates,
// and leaves approvals bound to another server out.
func TestBuildApprovalsAutoApprove(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := sambav1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	us := &sambav1.UpdateServer{Name: "updates", Namespace: "wsus"}
	mine := &sambav1.UpdateApproval{
		Name: "sec", Namespace: "wsus",
		Spec: sambav1.UpdateApprovalSpec{
			ServerRef: sambav1.LocalRef{Name: "updates"},
			Targets:   []sambav1.ApprovalTarget{{TargetGroup: "Pilote"}},
			Updates:   []sambav1.ApprovedUpdate{{KB: "5000001"}},
			AutoApprove: &sambav1.UpdateAutoApproveSpec{
				Classifications: []string{"Security Updates"},
			},
		},
	}
	other := &sambav1.UpdateApproval{
		Name: "other", Namespace: "wsus",
		Spec: sambav1.UpdateApprovalSpec{
			ServerRef:   sambav1.LocalRef{Name: "other-server"},
			AutoApprove: &sambav1.UpdateAutoApproveSpec{Classifications: []string{"Critical Updates"}},
		},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects([]client.Object{mine, other}...).Build()
	r := &UpdateServerReconciler{Client: c, Scheme: scheme}

	ap, err := r.buildApprovals(context.Background(), us)
	if err != nil {
		t.Fatalf("buildApprovals: %v", err)
	}
	g, ok := ap.Groups["Pilote"]
	if !ok {
		t.Fatalf("expected a Pilote group, got groups %v", ap.Groups)
	}
	if !contains(g.Classifications, "Security Updates") {
		t.Fatalf("Pilote must carry the Security Updates classification; got %+v", g)
	}
	if !contains(g.KBs, "5000001") {
		t.Fatalf("Pilote must keep the explicit KB alongside the rule; got %+v", g)
	}
	for name, grp := range ap.Groups {
		if contains(grp.Classifications, "Critical Updates") {
			t.Fatalf("approval for another server leaked into group %q: %+v", name, grp)
		}
	}
}

func contains(s []string, v string) bool {
	return slices.Contains(s, v)
}
