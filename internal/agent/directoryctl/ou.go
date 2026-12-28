package directoryctl

import (
	"context"
	"errors"
	"fmt"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// OUReconciler applies SambaOrganizationalUnit resources.
type OUReconciler struct{ *Env }

func (r *OUReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	ou := &sambav1.SambaOrganizationalUnit{}
	if err := r.Client.Get(ctx, req.NamespacedName, ou); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(ou.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if gone, err := r.finalize(ctx, ou, ou.Spec.DeletionPolicy, func() error { return r.remove(ctx, ou) }); gone || err != nil {
		if gone && err != nil {
			// Typically a non-empty OU: never deleted with objects inside. Say so instead of looking Applied.
			if meta.SetStatusCondition(&ou.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse,
				Reason: "DeletionBlocked", Message: err.Error(), ObservedGeneration: ou.Generation}) {
				_ = r.Client.Status().Update(ctx, ou)
			}
			return ctrl.Result{RequeueAfter: r.Resync}, nil
		}
		return ctrl.Result{}, err
	}
	before := ou.Status.DeepCopy()
	err := r.apply(ctx, ou)
	res := r.result(&ou.Status.Conditions, ou.Generation, err)
	ou.Status.ObservedGeneration = ou.Generation
	if !equality.Semantic.DeepEqual(before, &ou.Status) {
		if uerr := r.Client.Status().Update(ctx, ou); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

func (r *OUReconciler) apply(ctx context.Context, ou *sambav1.SambaOrganizationalUnit) error {
	parent, err := r.ouDN(ctx, ou.Spec.ParentRef)
	if err != nil {
		return err
	}
	dn := "OU=" + directory.EscapeRDN(ou.Spec.Name) + "," + parent
	cur, err := r.track(ctx, &ou.Status, dn, ou.Annotations[sambav1.AnnotationAdopt] == "true", "description")
	if err != nil {
		return err
	}
	if cur == nil {
		attrs := map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {ou.Spec.Name}}
		if ou.Spec.Description != nil {
			attrs["description"] = []string{*ou.Spec.Description}
		}
		if err := r.LDB.Modify(ctx, directory.NewAdd(dn, attrs)); err != nil {
			return err
		}
		return r.recordGUID(ctx, &ou.Status, dn)
	}
	if ou.Spec.Description != nil && cur.First("description") != *ou.Spec.Description {
		return r.LDB.Modify(ctx, directory.NewModify(cur.DN, directory.Change{Op: "replace", Attr: "description", Values: []string{*ou.Spec.Description}}))
	}
	return nil
}

func (r *OUReconciler) remove(ctx context.Context, ou *sambav1.SambaOrganizationalUnit) error {
	if ou.Status.ObjectGUID == "" {
		return nil
	}
	cur, err := r.LDB.ByGUID(ctx, ou.Status.ObjectGUID)
	if errors.Is(err, directory.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	children, err := r.LDB.Search(ctx, cur.DN, "one", "", "objectGUID")
	if err != nil {
		return err
	}
	if len(children) > 0 {
		return fmt.Errorf("organizational unit %s is not empty (%d objects): not deleted", cur.DN, len(children))
	}
	return r.LDB.Delete(ctx, cur.DN)
}

// track finds the AD object of a resource: by objectGUID when known, otherwise at its expected DN, which is
// taken over only with the adoption annotation. A nil entry means the object must be created.
func (e *Env) track(ctx context.Context, st *sambav1.DirectoryStatus, dn string, adopt bool, attrs ...string) (*directory.Entry, error) {
	attrs = append(attrs, "objectGUID")
	if st.ObjectGUID != "" {
		cur, err := e.LDB.ByGUID(ctx, st.ObjectGUID, attrs...)
		if err == nil {
			st.DN = cur.DN
			return &cur, nil
		}
		if !errors.Is(err, directory.ErrNotFound) {
			return nil, err
		}
		st.ObjectGUID, st.DN = "", "" // deleted out of band: recreated below
	}
	es, err := e.LDB.Search(ctx, dn, "base", "", attrs...)
	if err != nil {
		return nil, err
	}
	if len(es) == 0 {
		return nil, nil
	}
	if !adopt {
		return nil, conflict(fmt.Sprintf("%s already exists and is not managed; set annotation %s=true to adopt it", dn, sambav1.AnnotationAdopt))
	}
	st.ObjectGUID, st.DN = es[0].First("objectGUID"), es[0].DN
	return &es[0], nil
}

func (e *Env) recordGUID(ctx context.Context, st *sambav1.DirectoryStatus, dn string) error {
	es, err := e.LDB.Search(ctx, dn, "base", "", "objectGUID")
	if err != nil {
		return err
	}
	if len(es) == 0 {
		return fmt.Errorf("%s not found right after creation", dn)
	}
	st.ObjectGUID, st.DN = es[0].First("objectGUID"), es[0].DN
	return nil
}
