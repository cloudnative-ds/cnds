package directoryctl

import (
	"context"
	"slices"

	"k8s.io/apimachinery/pkg/api/equality"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// DNSRecordReconciler applies SambaDNSRecord resources. It adds missing records and removes only the
// records it created itself (status.applied): records added by hand or by machines joining the domain
// are never touched.
type DNSRecordReconciler struct{ *Env }

func (r *DNSRecordReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	rec := &sambav1.SambaDNSRecord{}
	if err := r.Client.Get(ctx, req.NamespacedName, rec); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(rec.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	typ := string(rec.Spec.Type)
	if gone, err := r.finalize(ctx, rec, rec.Spec.DeletionPolicy, func() error {
		for _, v := range rec.Status.Applied {
			if err := r.DNS.Delete(ctx, rec.Spec.Zone, rec.Spec.Name, typ, v); err != nil {
				return err
			}
		}
		return nil
	}); gone || err != nil {
		return ctrl.Result{}, err
	}
	before := rec.Status.DeepCopy()
	err := r.apply(ctx, rec)
	res := r.result(&rec.Status.Conditions, rec.Generation, err)
	rec.Status.ObservedGeneration = rec.Generation
	if !equality.Semantic.DeepEqual(before, &rec.Status) {
		if uerr := r.Client.Status().Update(ctx, rec); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

func (r *DNSRecordReconciler) apply(ctx context.Context, rec *sambav1.SambaDNSRecord) error {
	typ := string(rec.Spec.Type)
	want := make([]string, 0, len(rec.Spec.Data))
	for _, v := range rec.Spec.Data {
		if n := directory.Normalize(typ, v); !slices.Contains(want, n) {
			want = append(want, n)
		}
	}
	cur, err := r.DNS.Query(ctx, rec.Spec.Zone, rec.Spec.Name, typ)
	if err != nil {
		return err
	}
	// Records this resource created and no longer declares.
	var applied []string
	for _, v := range rec.Status.Applied {
		if slices.Contains(want, v) {
			applied = append(applied, v)
			continue
		}
		if slices.Contains(cur, v) {
			if err := r.DNS.Delete(ctx, rec.Spec.Zone, rec.Spec.Name, typ, v); err != nil {
				rec.Status.Applied = append(applied, v)
				return err
			}
		}
	}
	// Missing records. A record that already existed is not recorded as ours.
	for _, v := range want {
		if slices.Contains(cur, v) {
			continue
		}
		if err := r.DNS.Add(ctx, rec.Spec.Zone, rec.Spec.Name, typ, v); err != nil {
			rec.Status.Applied = applied
			return err
		}
		if !slices.Contains(applied, v) {
			applied = append(applied, v)
		}
	}
	rec.Status.Applied = applied
	return nil
}
