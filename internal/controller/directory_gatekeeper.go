package controller

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// +kubebuilder:rbac:groups=cnds.dev,resources=sambaorganizationalunits;sambagroups;sambausers;sambacomputers;sambadnsrecords;sambadnszones;sambagrouppolicies;sambatrustedcas;sambagmsas;sambapasswordpolicies;sambatrusts;sambasites,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambaorganizationalunits/status;sambagroups/status;sambausers/status;sambacomputers/status;sambadnsrecords/status;sambadnszones/status;sambagrouppolicies/status;sambatrustedcas/status;sambagmsas/status;sambapasswordpolicies/status;sambatrusts/status;sambasites/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambaorganizationalunits/finalizers;sambagroups/finalizers;sambausers/finalizers;sambacomputers/finalizers;sambadnsrecords/finalizers;sambadnszones/finalizers;sambagrouppolicies/finalizers;sambatrustedcas/finalizers;sambagmsas/finalizers;sambapasswordpolicies/finalizers;sambatrusts/finalizers;sambasites/finalizers,verbs=update

// DirectoryKind adapts one directory resource type for the gatekeeper.
type DirectoryKind struct {
	Name    string
	New     func() client.Object
	NewList func() client.ObjectList
	Domain  func(client.Object) string
	Conds   func(client.Object) *[]metav1.Condition
	Items   func(client.ObjectList) []client.Object
}

// DirectoryKinds lists the directory resources.
var DirectoryKinds = []DirectoryKind{
	{
		Name: "sambaorganizationalunit", New: func() client.Object { return &sambav1.SambaOrganizationalUnit{} },
		NewList: func() client.ObjectList { return &sambav1.SambaOrganizationalUnitList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaOrganizationalUnit).Spec.DomainRef.Name },
		Conds: func(o client.Object) *[]metav1.Condition {
			return &o.(*sambav1.SambaOrganizationalUnit).Status.Conditions
		},
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaOrganizationalUnitList).Items))
			for i := range l.(*sambav1.SambaOrganizationalUnitList).Items {
				out = append(out, &l.(*sambav1.SambaOrganizationalUnitList).Items[i])
			}
			return out
		},
	},
	{
		Name: "sambagroup", New: func() client.Object { return &sambav1.SambaGroup{} },
		NewList: func() client.ObjectList { return &sambav1.SambaGroupList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaGroup).Spec.DomainRef.Name },
		Conds:   func(o client.Object) *[]metav1.Condition { return &o.(*sambav1.SambaGroup).Status.Conditions },
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaGroupList).Items))
			for i := range l.(*sambav1.SambaGroupList).Items {
				out = append(out, &l.(*sambav1.SambaGroupList).Items[i])
			}
			return out
		},
	},
	{
		Name: "sambauser", New: func() client.Object { return &sambav1.SambaUser{} },
		NewList: func() client.ObjectList { return &sambav1.SambaUserList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaUser).Spec.DomainRef.Name },
		Conds:   func(o client.Object) *[]metav1.Condition { return &o.(*sambav1.SambaUser).Status.Conditions },
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaUserList).Items))
			for i := range l.(*sambav1.SambaUserList).Items {
				out = append(out, &l.(*sambav1.SambaUserList).Items[i])
			}
			return out
		},
	},
	{
		Name: "sambacomputer", New: func() client.Object { return &sambav1.SambaComputer{} },
		NewList: func() client.ObjectList { return &sambav1.SambaComputerList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaComputer).Spec.DomainRef.Name },
		Conds:   func(o client.Object) *[]metav1.Condition { return &o.(*sambav1.SambaComputer).Status.Conditions },
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaComputerList).Items))
			for i := range l.(*sambav1.SambaComputerList).Items {
				out = append(out, &l.(*sambav1.SambaComputerList).Items[i])
			}
			return out
		},
	},
	{
		Name: "sambadnsrecord", New: func() client.Object { return &sambav1.SambaDNSRecord{} },
		NewList: func() client.ObjectList { return &sambav1.SambaDNSRecordList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaDNSRecord).Spec.DomainRef.Name },
		Conds:   func(o client.Object) *[]metav1.Condition { return &o.(*sambav1.SambaDNSRecord).Status.Conditions },
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaDNSRecordList).Items))
			for i := range l.(*sambav1.SambaDNSRecordList).Items {
				out = append(out, &l.(*sambav1.SambaDNSRecordList).Items[i])
			}
			return out
		},
	},
	{
		Name: "sambadnszone", New: func() client.Object { return &sambav1.SambaDNSZone{} },
		NewList: func() client.ObjectList { return &sambav1.SambaDNSZoneList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaDNSZone).Spec.DomainRef.Name },
		Conds:   func(o client.Object) *[]metav1.Condition { return &o.(*sambav1.SambaDNSZone).Status.Conditions },
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaDNSZoneList).Items))
			for i := range l.(*sambav1.SambaDNSZoneList).Items {
				out = append(out, &l.(*sambav1.SambaDNSZoneList).Items[i])
			}
			return out
		},
	},
	{
		Name: "sambasite", New: func() client.Object { return &sambav1.SambaSite{} },
		NewList: func() client.ObjectList { return &sambav1.SambaSiteList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaSite).Spec.DomainRef.Name },
		Conds:   func(o client.Object) *[]metav1.Condition { return &o.(*sambav1.SambaSite).Status.Conditions },
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaSiteList).Items))
			for i := range l.(*sambav1.SambaSiteList).Items {
				out = append(out, &l.(*sambav1.SambaSiteList).Items[i])
			}
			return out
		},
	},
	{
		Name: "sambagrouppolicy", New: func() client.Object { return &sambav1.SambaGroupPolicy{} },
		NewList: func() client.ObjectList { return &sambav1.SambaGroupPolicyList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaGroupPolicy).Spec.DomainRef.Name },
		Conds:   func(o client.Object) *[]metav1.Condition { return &o.(*sambav1.SambaGroupPolicy).Status.Conditions },
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaGroupPolicyList).Items))
			for i := range l.(*sambav1.SambaGroupPolicyList).Items {
				out = append(out, &l.(*sambav1.SambaGroupPolicyList).Items[i])
			}
			return out
		},
	},
	{
		Name: "sambagmsa", New: func() client.Object { return &sambav1.SambaGMSA{} },
		NewList: func() client.ObjectList { return &sambav1.SambaGMSAList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaGMSA).Spec.DomainRef.Name },
		Conds:   func(o client.Object) *[]metav1.Condition { return &o.(*sambav1.SambaGMSA).Status.Conditions },
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaGMSAList).Items))
			for i := range l.(*sambav1.SambaGMSAList).Items {
				out = append(out, &l.(*sambav1.SambaGMSAList).Items[i])
			}
			return out
		},
	},
	{
		Name: "sambapasswordpolicy", New: func() client.Object { return &sambav1.SambaPasswordPolicy{} },
		NewList: func() client.ObjectList { return &sambav1.SambaPasswordPolicyList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaPasswordPolicy).Spec.DomainRef.Name },
		Conds:   func(o client.Object) *[]metav1.Condition { return &o.(*sambav1.SambaPasswordPolicy).Status.Conditions },
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaPasswordPolicyList).Items))
			for i := range l.(*sambav1.SambaPasswordPolicyList).Items {
				out = append(out, &l.(*sambav1.SambaPasswordPolicyList).Items[i])
			}
			return out
		},
	},
	{
		Name: "sambatrustedca", New: func() client.Object { return &sambav1.SambaTrustedCA{} },
		NewList: func() client.ObjectList { return &sambav1.SambaTrustedCAList{} },
		Domain:  func(o client.Object) string { return o.(*sambav1.SambaTrustedCA).Spec.DomainRef.Name },
		Conds:   func(o client.Object) *[]metav1.Condition { return &o.(*sambav1.SambaTrustedCA).Status.Conditions },
		Items: func(l client.ObjectList) []client.Object {
			out := make([]client.Object, 0, len(l.(*sambav1.SambaTrustedCAList).Items))
			for i := range l.(*sambav1.SambaTrustedCAList).Items {
				out = append(out, &l.(*sambav1.SambaTrustedCAList).Items[i])
			}
			return out
		},
	},
}

// DirectoryGatekeeper handles directory resources whose domain is not Managed. It never writes into the
// directory: it explains why the resource is not applied and releases finalizers, so that resources can
// always be deleted, even after their domain is gone (spec §5.10). Managed domains are left to the DC agent.
type DirectoryGatekeeper struct {
	client.Client
	Kind DirectoryKind
}

func (g *DirectoryGatekeeper) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	obj := g.Kind.New()
	if err := g.Get(ctx, req.NamespacedName, obj); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	domain := &sambav1.SambaDomain{}
	err := g.Get(ctx, types.NamespacedName{Namespace: obj.GetNamespace(), Name: g.Kind.Domain(obj)}, domain)
	var reason, msg string
	switch {
	case apierrors.IsNotFound(err):
		reason, msg = sambav1.ReasonDomainNotFound, fmt.Sprintf("SambaDomain %s not found", g.Kind.Domain(obj))
	case err != nil:
		return ctrl.Result{}, err
	case !domain.DeletionTimestamp.IsZero():
		reason, msg = sambav1.ReasonDomainNotFound, fmt.Sprintf("SambaDomain %s is being deleted", domain.Name)
	case domain.Spec.Management != sambav1.ManagementManaged:
		reason, msg = sambav1.ReasonDomainDetached, fmt.Sprintf("SambaDomain %s is %s: directory resources are not applied", domain.Name, domain.Spec.Management)
	default:
		return ctrl.Result{}, nil // Managed: the DC agent reconciles it
	}
	if !obj.GetDeletionTimestamp().IsZero() {
		// Released without touching the directory: nobody may write into a domain that is not Managed.
		if controllerutil.RemoveFinalizer(obj, sambav1.DirectoryFinalizer) {
			return ctrl.Result{}, client.IgnoreNotFound(g.Update(ctx, obj))
		}
		return ctrl.Result{}, nil
	}
	if meta.SetStatusCondition(g.Kind.Conds(obj), metav1.Condition{
		Type: "Ready", Status: metav1.ConditionFalse, Reason: reason, Message: msg, ObservedGeneration: obj.GetGeneration(),
	}) {
		return ctrl.Result{}, client.IgnoreNotFound(g.Status().Update(ctx, obj))
	}
	return ctrl.Result{}, nil
}

// SetupWithManager watches the resources and their domain.
func (g *DirectoryGatekeeper) SetupWithManager(mgr ctrl.Manager) error {
	byDomain := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		l := g.Kind.NewList()
		if err := g.List(ctx, l, client.InNamespace(o.GetNamespace())); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for _, it := range g.Kind.Items(l) {
			if g.Kind.Domain(it) == o.GetName() {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(it)})
			}
		}
		return reqs
	})
	return ctrl.NewControllerManagedBy(mgr).
		For(g.Kind.New()).
		Watches(&sambav1.SambaDomain{}, byDomain).
		Named("gatekeeper-" + g.Kind.Name).
		Complete(g)
}
