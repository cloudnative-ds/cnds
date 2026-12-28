package directoryctl

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// GMSAReconciler provisions Group Managed Service Accounts on a Managed domain. The agent runs samba-tool
// locally on sam.ldb without credentials (service-account create/delete, group-msa-membership add) — the DC
// computes the rotating password from the KDS root key created at provision.
type GMSAReconciler struct{ *Env }

func (r *GMSAReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	g := &sambav1.SambaGMSA{}
	if err := r.Client.Get(ctx, req.NamespacedName, g); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(g.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if gone, err := r.finalizeGMSA(ctx, g); gone || err != nil {
		return ctrl.Result{}, err
	}
	before := g.Status.DeepCopy()
	err := r.applyGMSA(ctx, g)
	res := r.result(&g.Status.Conditions, g.Generation, err)
	g.Status.ObservedGeneration = g.Generation
	if !equality.Semantic.DeepEqual(before, &g.Status) {
		if uerr := r.Client.Status().Update(ctx, g); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

func (r *GMSAReconciler) sam() []string { return []string{"-H", r.LDB.URL} }

// gmsaAlreadyGone reports whether a group-msa-membership remove failed only because the principal was not a
// member any more (e.g. removed out of band) — benign for a revoke, so the reconcile should not get stuck.
func gmsaAlreadyGone(out string) bool {
	s := strings.ToLower(out)
	return strings.Contains(s, "not a member") || strings.Contains(s, "no such") ||
		strings.Contains(s, "does not exist") || strings.Contains(s, "not found")
}

func (r *GMSAReconciler) tool(ctx context.Context, args ...string) (string, error) {
	out, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", args...)
	if err != nil {
		return out + stderr, fmt.Errorf("samba-tool %s: %w: %s", args[0]+" "+args[1], err, firstLine(stderr))
	}
	return out, nil
}

func (r *GMSAReconciler) applyGMSA(ctx context.Context, g *sambav1.SambaGMSA) error {
	sam := g.Name + "$"
	dn, err := r.lookup(ctx, sam)
	if err != nil {
		return err
	}
	if dn == "" {
		// Create the account (not idempotent: only when absent), then enable it (created disabled).
		dnsName := g.Spec.DNSHostName
		if dnsName == "" {
			dnsName = strings.ToLower(g.Name) + "." + r.Zone
		}
		args := append([]string{"service-account", "create"}, r.sam()...)
		args = append(args, "--name", g.Name, "--dns-host-name", dnsName)
		if g.Spec.PasswordIntervalDays > 0 {
			args = append(args, "--managed-password-interval", strconv.Itoa(g.Spec.PasswordIntervalDays))
		}
		if _, err := r.tool(ctx, args...); err != nil {
			return err
		}
		if _, err := r.tool(ctx, append([]string{"user", "enable", sam}, r.sam()...)...); err != nil {
			return err
		}
		if dn, err = r.lookup(ctx, sam); err != nil {
			return err
		}
	}
	g.Status.SAMAccountName, g.Status.DN = sam, dn

	// Authorize the declared viewers (idempotent), then REVOKE any that were authorized before but dropped
	// from the spec (S-20): a viewer removed from AllowedViewers must lose its read access to the gMSA
	// password, otherwise a former reader keeps decrypting the managed password forever.
	for _, p := range g.Spec.AllowedViewers {
		args := append([]string{"service-account", "group-msa-membership", "add"}, r.sam()...)
		args = append(args, "--name", g.Name, "--principal", r.resolvePrincipal(ctx, p))
		if _, err := r.tool(ctx, args...); err != nil {
			return err
		}
	}
	for _, old := range g.Status.Viewers {
		if slices.Contains(g.Spec.AllowedViewers, old) {
			continue
		}
		args := append([]string{"service-account", "group-msa-membership", "remove"}, r.sam()...)
		args = append(args, "--name", g.Name, "--principal", r.resolvePrincipal(ctx, old))
		if out, err := r.tool(ctx, args...); err != nil && !gmsaAlreadyGone(out) {
			return err
		}
	}
	g.Status.Viewers = slices.Clone(g.Spec.AllowedViewers)
	// The keytab provider's machine account is also a viewer. It only exists once the provider has joined,
	// so a missing account is not an error: the next reconcile authorizes it.
	if g.Spec.Keytab != nil {
		acct := g.ProviderAccount()
		args := append([]string{"service-account", "group-msa-membership", "add"}, r.sam()...)
		args = append(args, "--name", g.Name, "--principal", r.resolvePrincipal(ctx, acct))
		if out, err := r.tool(ctx, args...); err != nil {
			if !strings.Contains(out+err.Error(), "Unable to find") && !strings.Contains(out+err.Error(), "No such") {
				return err
			}
		} else {
			g.Status.Viewers = append(g.Status.Viewers, acct)
		}
	}
	return nil
}

// resolvePrincipal maps an AllowedViewers reference to a form samba-tool's
// group-msa-membership accepts. samba-tool resolves a bare sAMAccountName only for
// user/computer objects, NOT groups ("Principal <name> not found"), whereas a DN works for
// users, groups and computers alike. So resolve to the object's DN when the reference is a
// bare sAMAccountName that exists; leave it untouched when it is already a DN or cannot be
// resolved (a genuinely absent principal then yields samba-tool's own faithful error).
func (r *GMSAReconciler) resolvePrincipal(ctx context.Context, p string) string {
	if strings.Contains(p, "=") {
		return p // already a DN
	}
	if dn, err := r.lookup(ctx, p); err == nil && dn != "" {
		return dn
	}
	return p
}

// lookup returns the DN of the account with this sAMAccountName, or "" when absent.
func (r *GMSAReconciler) lookup(ctx context.Context, sam string) (string, error) {
	es, err := r.LDB.Search(ctx, r.BaseDN, "sub", "(sAMAccountName="+directory.EscapeFilter(sam)+")", "distinguishedName")
	if err != nil || len(es) == 0 {
		return "", err
	}
	return es[0].DN, nil
}

func (r *GMSAReconciler) finalizeGMSA(ctx context.Context, g *sambav1.SambaGMSA) (bool, error) {
	return r.finalize(ctx, g, g.Spec.DeletionPolicy, func() error {
		if _, err := r.tool(ctx, append([]string{"service-account", "delete"}, append(r.sam(), "--name", g.Name)...)...); err != nil {
			// Already gone is fine.
			if strings.Contains(err.Error(), "Unable to find") || strings.Contains(err.Error(), "No such") {
				return nil
			}
			return err
		}
		return nil
	})
}
