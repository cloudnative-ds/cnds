package directoryctl

import (
	"context"

	"k8s.io/apimachinery/pkg/api/equality"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// DNSZoneReconciler applies SambaDNSZone resources: it ensures the named zone (forward or reverse,
// e.g. "0.10.in-addr.arpa") exists in the AD DNS. On deletion with DeletionPolicy=Delete it removes the zone
// and every record it holds; Orphan (the default) leaves it in place.
type DNSZoneReconciler struct{ *Env }

func (r *DNSZoneReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	z := &sambav1.SambaDNSZone{}
	if err := r.Client.Get(ctx, req.NamespacedName, z); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(z.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if gone, err := r.finalize(ctx, z, z.Spec.DeletionPolicy, func() error {
		return r.DNS.ZoneDelete(ctx, z.Spec.Zone)
	}); gone || err != nil {
		return ctrl.Result{}, err
	}
	before := z.Status.DeepCopy()
	err := r.applyZone(ctx, z)
	res := r.result(&z.Status.Conditions, z.Generation, err)
	z.Status.ObservedGeneration = z.Generation
	if !equality.Semantic.DeepEqual(before, &z.Status) {
		if uerr := r.Client.Status().Update(ctx, z); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

// applyZone ensures the zone exists (idempotent: create only when absent).
func (r *DNSZoneReconciler) applyZone(ctx context.Context, z *sambav1.SambaDNSZone) error {
	ok, err := r.DNS.ZoneExists(ctx, z.Spec.Zone)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	return r.DNS.ZoneCreate(ctx, z.Spec.Zone)
}
