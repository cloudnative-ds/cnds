package directoryctl

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// PSOReconciler reconciles a SambaPasswordPolicy into an Active Directory Password Settings Object (PSO) with
// `samba-tool domain passwordsettings pso`. Managed domains only, PDC-only (single directory writer, S-04). It
// reads the current PSO first and writes only what differs (settings, precedence, the applied set), so a steady
// state is a no-op; the drift re-check runs each resync.
type PSOReconciler struct{ *Env }

func (r *PSOReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	p := &sambav1.SambaPasswordPolicy{}
	if err := r.Client.Get(ctx, req.NamespacedName, p); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if gone, err := r.finalize(ctx, p, p.Spec.DeletionPolicy, func() error { return r.psoDelete(ctx, p.Name) }); gone || err != nil {
		return ctrl.Result{}, err
	}
	if !r.mine(p.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	before := p.Status.DeepCopy()
	err := r.apply(ctx, p)
	res := r.result(&p.Status.Conditions, p.Generation, err)
	p.Status.ObservedGeneration = p.Generation
	if !equalStatus(before, &p.Status) {
		if uerr := r.Client.Status().Update(ctx, p); uerr != nil {
			return ctrl.Result{RequeueAfter: r.Resync}, nil
		}
	}
	return res, nil
}

func (r *PSOReconciler) apply(ctx context.Context, p *sambav1.SambaPasswordPolicy) error {
	name := p.Name
	want, err := r.resolveTargets(ctx, p.Spec.AppliesTo)
	if err != nil {
		return err // refNotReady: a referenced user/group is missing or not ready yet
	}

	exists, cur, curPrec, appliedCNs := r.psoShow(ctx, name)
	// A precedence change cannot be done with `pso set`, so recreate the PSO; the applied set is re-enforced below.
	if exists && curPrec != int(p.Spec.Precedence) {
		if err := r.psoDelete(ctx, name); err != nil {
			return err
		}
		exists, appliedCNs = false, nil
	}
	if !exists {
		flags := passwordSettingsFlags(&p.Spec.Policy, passwordSettings{}) // empty current -> all set fields
		args := append([]string{"domain", "passwordsettings", "pso", "create", name, strconv.Itoa(int(p.Spec.Precedence))}, flags...)
		if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", args...); err != nil {
			return fmt.Errorf("pso create %q: %w: %s", name, err, firstLine(stderr))
		}
	} else if diff := passwordSettingsFlags(&p.Spec.Policy, cur); len(diff) > 0 {
		args := append([]string{"domain", "passwordsettings", "pso", "set", name}, diff...)
		if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", args...); err != nil {
			return fmt.Errorf("pso set %q: %w: %s", name, err, firstLine(stderr))
		}
	}

	// Enforce the applied set: link the declared targets, unlink the rest.
	wantSet := lowerSet(want)
	haveSet := lowerSet(appliedCNs)
	for _, w := range want {
		if !haveSet[strings.ToLower(w)] {
			if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "domain", "passwordsettings", "pso", "apply", name, w); err != nil {
				return fmt.Errorf("pso apply %q to %q: %w: %s", name, w, err, firstLine(stderr))
			}
		}
	}
	for _, cn := range appliedCNs {
		if !wantSet[strings.ToLower(cn)] {
			// Best-effort unlink of a target removed from the spec (or linked out of band).
			_, _, _ = r.LDB.Runner.Run(ctx, "", "samba-tool", "domain", "passwordsettings", "pso", "unapply", name, cn)
		}
	}

	p.Status.PSOName = name
	p.Status.AppliedTo = want
	return nil
}

// psoShow returns whether the PSO exists, its parsed settings, its precedence, and the CN (sAMAccountName) of
// each currently-linked target. A show error is treated as "does not exist".
func (r *PSOReconciler) psoShow(ctx context.Context, name string) (exists bool, cur passwordSettings, precedence int, applied []string) {
	out, _, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "domain", "passwordsettings", "pso", "show", name)
	if err != nil {
		return false, passwordSettings{}, 0, nil
	}
	cur = parsePasswordSettings(out)
	for line := range strings.SplitSeq(out, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(l), "precedence") {
			if _, after, ok := strings.CutLast(l, ":"); ok {
				precedence, _ = strconv.Atoi(strings.TrimSpace(after))
			}
		} else if strings.HasPrefix(strings.ToUpper(l), "CN=") {
			applied = append(applied, strings.TrimPrefix(rdnOf(l), "CN="))
		}
	}
	return true, cur, precedence, applied
}

func (r *PSOReconciler) psoDelete(ctx context.Context, name string) error {
	if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "domain", "passwordsettings", "pso", "delete", name); err != nil {
		if strings.Contains(strings.ToLower(firstLine(stderr)), "unable to find") || strings.Contains(strings.ToLower(firstLine(stderr)), "no such") {
			return nil // already gone
		}
		return fmt.Errorf("pso delete %q: %w: %s", name, err, firstLine(stderr))
	}
	return nil
}

// resolveTargets maps the appliesTo refs (SambaUser/SambaGroup CRs) to their sAMAccountName, waiting (refNotReady)
// on any that is missing or not yet Ready.
func (r *PSOReconciler) resolveTargets(ctx context.Context, refs []sambav1.GroupMember) ([]string, error) {
	var out []string
	for _, m := range refs {
		key := types.NamespacedName{Namespace: r.Namespace, Name: m.Name}
		switch m.Kind {
		case "SambaUser":
			u := &sambav1.SambaUser{}
			if err := r.Client.Get(ctx, key, u); err != nil {
				return nil, notReady(fmt.Sprintf("SambaUser %s: %v", m.Name, err))
			}
			if u.Status.ObjectGUID == "" || !meta.IsStatusConditionTrue(u.Status.Conditions, "Ready") {
				return nil, notReady(fmt.Sprintf("SambaUser %s is not ready", m.Name))
			}
			out = append(out, u.Spec.SAMAccountName)
		case "SambaGroup":
			g := &sambav1.SambaGroup{}
			if err := r.Client.Get(ctx, key, g); err != nil {
				return nil, notReady(fmt.Sprintf("SambaGroup %s: %v", m.Name, err))
			}
			if g.Status.ObjectGUID == "" || !meta.IsStatusConditionTrue(g.Status.Conditions, "Ready") {
				return nil, notReady(fmt.Sprintf("SambaGroup %s is not ready", m.Name))
			}
			out = append(out, g.Spec.Name)
		}
	}
	return out, nil
}

func lowerSet(ss []string) map[string]bool {
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		m[strings.ToLower(s)] = true
	}
	return m
}

func equalStatus(a, b *sambav1.SambaPasswordPolicyStatus) bool {
	if a.PSOName != b.PSOName || a.ObservedGeneration != b.ObservedGeneration || len(a.AppliedTo) != len(b.AppliedTo) || len(a.Conditions) != len(b.Conditions) {
		return false
	}
	for i := range a.AppliedTo {
		if a.AppliedTo[i] != b.AppliedTo[i] {
			return false
		}
	}
	for i := range a.Conditions {
		if a.Conditions[i].Type != b.Conditions[i].Type || a.Conditions[i].Status != b.Conditions[i].Status || a.Conditions[i].Reason != b.Conditions[i].Reason || a.Conditions[i].Message != b.Conditions[i].Message {
			return false
		}
	}
	return true
}
