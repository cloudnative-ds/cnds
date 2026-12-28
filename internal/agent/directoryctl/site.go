package directoryctl

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// SiteReconciler applies SambaSite resources: it ensures the AD site exists and that exactly the declared
// subnets are bound to it (a subnet dropped from the spec is unbound). Managed domains only, and only on the
// PDC-emulator holder (the single directory writer, S-04). Idempotency is read from the directory; mutations
// go through `samba-tool sites` on the local sam.ldb (no domain credentials).
type SiteReconciler struct{ *Env }

const defaultFirstSite = "Default-First-Site-Name"

func (r *SiteReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	s := &sambav1.SambaSite{}
	if err := r.Client.Get(ctx, req.NamespacedName, s); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(s.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if gone, err := r.finalize(ctx, s, s.Spec.DeletionPolicy, func() error {
		return r.deleteSite(ctx, s.Spec.Name)
	}); gone || err != nil {
		return ctrl.Result{}, err
	}
	before := s.Status.DeepCopy()
	err := r.applySite(ctx, s)
	res := r.result(&s.Status.Conditions, s.Generation, err)
	s.Status.ObservedGeneration = s.Generation
	if !equality.Semantic.DeepEqual(before, &s.Status) {
		if uerr := r.Client.Status().Update(ctx, s); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

func (r *SiteReconciler) sitesBase() string { return "CN=Sites,CN=Configuration," + r.BaseDN }

// tool runs `samba-tool sites …` against the local sam.ldb.
func (r *SiteReconciler) tool(ctx context.Context, args ...string) error {
	full := append(slices.Clone(args), "-H", r.LDB.URL)
	out, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", full...)
	if err != nil {
		return fmt.Errorf("samba-tool %s: %w: %s", strings.Join(args, " "), err, firstLine(out+stderr))
	}
	return nil
}

// siteExists reports whether the AD site object exists.
func (r *SiteReconciler) siteExists(ctx context.Context, name string) (bool, error) {
	dn := "CN=" + directory.EscapeRDN(name) + "," + r.sitesBase()
	es, err := r.LDB.Search(ctx, dn, "base", "(objectClass=site)", "cn")
	if err != nil {
		return false, err
	}
	return len(es) > 0, nil
}

// subnetsOf returns the CIDRs currently bound to the site.
func (r *SiteReconciler) subnetsOf(ctx context.Context, name string) ([]string, error) {
	siteDN := "CN=" + directory.EscapeRDN(name) + "," + r.sitesBase()
	es, err := r.LDB.Search(ctx, "CN=Subnets,"+r.sitesBase(), "one",
		"(siteObject="+directory.EscapeFilter(siteDN)+")", "cn")
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.First("cn"))
	}
	return out, nil
}

func (r *SiteReconciler) applySite(ctx context.Context, s *sambav1.SambaSite) error {
	ok, err := r.siteExists(ctx, s.Spec.Name)
	if err != nil {
		return err
	}
	if !ok {
		if err := r.tool(ctx, "sites", "create", s.Spec.Name); err != nil {
			return err
		}
	}
	current, err := r.subnetsOf(ctx, s.Spec.Name)
	if err != nil {
		return err
	}
	// Bind declared subnets not yet present.
	for _, cidr := range s.Spec.Subnets {
		if !slices.Contains(current, cidr) {
			if err := r.tool(ctx, "sites", "subnet", "create", cidr, s.Spec.Name); err != nil {
				return err
			}
		}
	}
	// Unbind subnets bound to this site but no longer declared.
	for _, cidr := range current {
		if !slices.Contains(s.Spec.Subnets, cidr) {
			if err := r.tool(ctx, "sites", "subnet", "remove", cidr); err != nil {
				return err
			}
		}
	}
	s.Status.AppliedSubnets = slices.Clone(s.Spec.Subnets)
	return nil
}

// deleteSite removes the site's subnets then the (empty) site. The built-in Default-First-Site-Name is never
// removed. Removing a site that still holds a DC fails (samba-tool refuses) — the resource then stays
// NotReady until the DC is moved out, which is the safe behaviour.
func (r *SiteReconciler) deleteSite(ctx context.Context, name string) error {
	if name == defaultFirstSite {
		return nil
	}
	subs, err := r.subnetsOf(ctx, name)
	if err != nil {
		return err
	}
	for _, cidr := range subs {
		if err := r.tool(ctx, "sites", "subnet", "remove", cidr); err != nil {
			return err
		}
	}
	ok, err := r.siteExists(ctx, name)
	if err != nil || !ok {
		return err
	}
	return r.tool(ctx, "sites", "remove", name)
}
