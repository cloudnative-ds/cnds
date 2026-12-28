package directoryctl

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// groupType values of security groups (MS-ADTS 2.2.12).
var groupTypes = map[sambav1.GroupScope]string{
	"Global":      "-2147483646",
	"DomainLocal": "-2147483644",
	"Universal":   "-2147483640",
}

// GroupReconciler applies SambaGroup resources. The declared member list is enforced.
type GroupReconciler struct{ *Env }

func (r *GroupReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	g := &sambav1.SambaGroup{}
	if err := r.Client.Get(ctx, req.NamespacedName, g); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(g.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if gone, err := r.finalize(ctx, g, g.Spec.DeletionPolicy, func() error { return r.removeByGUID(ctx, g.Status.ObjectGUID) }); gone || err != nil {
		return ctrl.Result{}, err
	}
	before := g.Status.DeepCopy()
	err := r.apply(ctx, g)
	res := r.result(&g.Status.Conditions, g.Generation, err)
	g.Status.ObservedGeneration = g.Generation
	if !equality.Semantic.DeepEqual(before, &g.Status) {
		if uerr := r.Client.Status().Update(ctx, g); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

func (r *GroupReconciler) apply(ctx context.Context, g *sambav1.SambaGroup) error {
	parent, err := r.ouDN(ctx, g.Spec.OURef)
	if err != nil {
		return err
	}
	dn := "CN=" + directory.EscapeRDN(g.Spec.Name) + "," + parent
	cur, err := r.track(ctx, &g.Status, dn, g.Annotations[sambav1.AnnotationAdopt] == "true", "description", "member")
	if err != nil {
		return err
	}
	scope := g.Spec.Scope
	if scope == "" {
		scope = "Global"
	}
	if cur == nil {
		attrs := map[string][]string{
			"objectClass": {"group"}, "sAMAccountName": {g.Spec.Name}, "groupType": {groupTypes[scope]},
		}
		if g.Spec.Description != nil {
			attrs["description"] = []string{*g.Spec.Description}
		}
		if err := r.LDB.Modify(ctx, directory.NewAdd(dn, attrs)); err != nil {
			return err
		}
		if err := r.recordGUID(ctx, &g.Status, dn); err != nil {
			return err
		}
		e, err := r.LDB.ByGUID(ctx, g.Status.ObjectGUID, "description", "member")
		if err != nil {
			return err
		}
		cur = &e
	}
	if !strings.EqualFold(parentOf(cur.DN), parent) {
		if err := r.LDB.Rename(ctx, cur.DN, rdnOf(cur.DN)+","+parent); err != nil {
			return err
		}
		g.Status.DN = rdnOf(cur.DN) + "," + parent
		cur.DN = g.Status.DN
	}
	if g.Spec.Description != nil && cur.First("description") != *g.Spec.Description {
		if err := r.LDB.Modify(ctx, directory.NewModify(cur.DN, directory.Change{Op: "replace", Attr: "description", Values: []string{*g.Spec.Description}})); err != nil {
			return err
		}
	}
	want, err := r.memberDNs(ctx, g)
	if err != nil {
		return err
	}
	if !sameDNs(cur.Attrs["member"], want) {
		if err := r.LDB.Modify(ctx, directory.NewModify(cur.DN, directory.Change{Op: "replace", Attr: "member", Values: want})); err != nil {
			return err
		}
	}
	return r.enforceBuiltinMemberships(ctx, g, cur.DN)
}

// enforceBuiltinMemberships makes this group a member of the built-in groups listed in spec.memberOf — the
// ONLY sanctioned write outside RootOU. Each target must be in the domain's
// spec.directory.allowedBuiltinGroups allowlist (second lock, enforced here at the write point), else the
// group is not Ready. Reconciliation is stateless over the allowlist: this group's DN is a member of a
// built-in iff that built-in is in memberOf. The operator only ever touches its OWN DN in the built-in's
// `member` — never the built-in's other members or ACLs.
func (r *GroupReconciler) enforceBuiltinMemberships(ctx context.Context, g *sambav1.SambaGroup, selfDN string) error {
	d := &sambav1.SambaDomain{}
	if err := r.Client.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: r.Domain}, d); err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, b := range d.Spec.Directory.AllowedBuiltinGroups {
		allowed[strings.ToLower(strings.TrimSpace(b))] = true
	}
	want := map[string]bool{}
	for _, b := range g.Spec.MemberOf {
		if !allowed[strings.ToLower(strings.TrimSpace(b))] {
			return notReady(fmt.Sprintf("built-in group %q is not in the domain's spec.directory.allowedBuiltinGroups", b))
		}
		want[strings.ToLower(strings.TrimSpace(b))] = true
	}
	// Reconcile every allow-listed built-in: our DN is a member iff that built-in is wanted.
	for _, b := range d.Spec.Directory.AllowedBuiltinGroups {
		es, err := r.LDB.Search(ctx, r.BaseDN, "sub", "(&(objectClass=group)(sAMAccountName="+directory.EscapeFilter(b)+"))", "member")
		if err != nil {
			return err
		}
		if len(es) == 0 {
			if want[strings.ToLower(strings.TrimSpace(b))] {
				return notReady(fmt.Sprintf("built-in group %q not found in the directory", b))
			}
			continue
		}
		bdn := es[0].DN
		isMember := containsDNFold(es[0].Attrs["member"], selfDN)
		switch {
		case want[strings.ToLower(strings.TrimSpace(b))] && !isMember:
			if err := r.LDB.Modify(ctx, directory.NewModify(bdn, directory.Change{Op: "add", Attr: "member", Values: []string{selfDN}})); err != nil {
				return err
			}
			r.Recorder.Eventf(g, nil, "Normal", "BuiltinMembershipGranted", "BuiltinMembershipGranted", "added group %q to built-in %q (Tier-0)", g.Spec.Name, b)
		case !want[strings.ToLower(strings.TrimSpace(b))] && isMember:
			if err := r.LDB.Modify(ctx, directory.NewModify(bdn, directory.Change{Op: "delete", Attr: "member", Values: []string{selfDN}})); err != nil {
				return err
			}
			r.Recorder.Eventf(g, nil, "Normal", "BuiltinMembershipRevoked", "BuiltinMembershipRevoked", "removed group %q from built-in %q", g.Spec.Name, b)
		}
	}
	return nil
}

// containsDNFold reports whether dn is present in dns, comparing distinguished names case-insensitively.
func containsDNFold(dns []string, dn string) bool {
	for _, d := range dns {
		if strings.EqualFold(d, dn) {
			return true
		}
	}
	return false
}

// memberDNs resolves members through their resources; every member must be ready and in the same domain.
func (r *GroupReconciler) memberDNs(ctx context.Context, g *sambav1.SambaGroup) ([]string, error) {
	var dns []string
	for _, m := range g.Spec.Members {
		key := types.NamespacedName{Namespace: r.Namespace, Name: m.Name}
		var domain, dn string
		var ready bool
		switch m.Kind {
		case "SambaUser":
			u := &sambav1.SambaUser{}
			if err := r.Client.Get(ctx, key, u); err != nil {
				return nil, notReady(fmt.Sprintf("member SambaUser %s: %v", m.Name, err))
			}
			domain, dn, ready = u.Spec.DomainRef.Name, u.Status.DN, meta.IsStatusConditionTrue(u.Status.Conditions, "Ready")
		case "SambaGroup":
			if m.Name == g.Name {
				return nil, fmt.Errorf("group %s cannot be a member of itself", g.Name)
			}
			o := &sambav1.SambaGroup{}
			if err := r.Client.Get(ctx, key, o); err != nil {
				return nil, notReady(fmt.Sprintf("member SambaGroup %s: %v", m.Name, err))
			}
			domain, dn, ready = o.Spec.DomainRef.Name, o.Status.DN, meta.IsStatusConditionTrue(o.Status.Conditions, "Ready")
		}
		if domain != r.Domain {
			return nil, fmt.Errorf("member %s %s belongs to domain %q, not %q", m.Kind, m.Name, domain, r.Domain)
		}
		if !ready || dn == "" {
			return nil, notReady(fmt.Sprintf("member %s %s is not ready", m.Kind, m.Name))
		}
		dns = append(dns, dn)
	}
	return dns, nil
}

func sameDNs(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, len(in))
		for i, v := range in {
			out[i] = strings.ToLower(v)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

func (e *Env) removeByGUID(ctx context.Context, guid string) error {
	if guid == "" {
		return nil
	}
	cur, err := e.LDB.ByGUID(ctx, guid)
	if errors.Is(err, directory.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return e.LDB.Delete(ctx, cur.DN)
}
