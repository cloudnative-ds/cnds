package directoryctl

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TrustReconciler creates and deletes Active Directory trusts for the local Managed domain. The agent runs
// `samba-tool domain trust create/delete` on the PDC (which holds the privileged local context); the remote
// admin credential comes from spec.remote.joinSecretRef and is passed to samba-tool over STDIN, never on argv
// nor in the environment. Cross-realm resolution of the remote forest must already work: the local domain
// needs dns.backend=bind9 with a conditionalForwarder for the remote realm (Samba's internal DNS cannot do
// per-zone forwarding, so the trust would otherwise fail to locate the remote DCs without a forwarding loop).
// A create failure surfaces its reason on the CR.
type TrustReconciler struct{ *Env }

// TrustDNS wires a trusted forest's forward zone into the local bind9 resolver and hot-reloads it, so the
// trust can locate the remote DCs by name without a DC restart (bind9 forwards per zone; Samba's internal DNS
// has only one global forwarder and cannot). It is implemented by the agent and injected via the Env; it is
// nil when the DC does not run the bind9 backend, in which case a trust still needs a manually configured
// conditionalForwarder for the remote realm.
type TrustDNS interface {
	EnsureForwardZone(ctx context.Context, realm string, servers []string) error
	RemoveForwardZone(ctx context.Context, realm string) error
}

func (r *TrustReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	t := &sambav1.SambaTrust{}
	if err := r.Client.Get(ctx, req.NamespacedName, t); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(t.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if gone, err := r.finalizeTrust(ctx, t); gone || err != nil {
		return ctrl.Result{}, err
	}
	before := t.Status.DeepCopy()
	err := r.applyTrust(ctx, t)
	res := r.result(&t.Status.Conditions, t.Generation, err)
	t.Status.TrustedRealm = strings.ToUpper(t.Spec.Remote.Realm)
	t.Status.ObservedGeneration = t.Generation
	if !equality.Semantic.DeepEqual(before, &t.Status) {
		if uerr := r.Client.Status().Update(ctx, t); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

// applyTrust creates the trust if it does not already exist (idempotent via `trust list`).
func (r *TrustReconciler) applyTrust(ctx context.Context, t *sambav1.SambaTrust) error {
	realm := strings.ToLower(t.Spec.Remote.Realm)
	// Auto-wire the bind9 forward zone for the remote forest (from spec.remote.dcAddresses) and hot-reload
	// named, so its DC-locator records resolve for the trust create and for ongoing cross-realm auth — with no
	// DC restart and no hand-written conditionalForwarder. No-op when the DC is not bind9 (TrustDNS nil) or no
	// addresses were given: a manual conditionalForwarder is then still required, as before.
	if r.TrustDNS != nil && len(t.Spec.Remote.DCAddresses) > 0 {
		if err := r.TrustDNS.EnsureForwardZone(ctx, realm, t.Spec.Remote.DCAddresses); err != nil {
			return fmt.Errorf("wire trust DNS for %s: %w", realm, err)
		}
	}
	if out, _, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "domain", "trust", "list"); err == nil {
		if strings.Contains(strings.ToLower(out), realm) {
			return nil // already established
		}
	}
	user, pass, err := r.trustCreds(ctx, t)
	if err != nil {
		return err
	}
	typ := string(t.Spec.Type)
	if typ == "" {
		typ = string(sambav1.TrustTypeExternal)
	}
	dir := string(t.Spec.Direction)
	if dir == "" {
		dir = string(sambav1.TrustDirectionBoth)
	}
	// The remote admin is given as a UPN (user@REMOTE.REALM) so Kerberos targets the remote realm, not the
	// local one. Kerberos is required (both forests run ntlm auth = disabled). We deliberately do NOT pass
	// --ipaddress: it builds the SPN from the IP and breaks the authenticated LSA query; the bind9 conditional
	// forwarder resolves the remote DC-locator records by name instead.
	args := []string{"domain", "trust", "create", realm,
		"--type=" + typ, "--direction=" + dir,
		"-U", user + "@" + strings.ToUpper(t.Spec.Remote.Realm),
		"--use-kerberos=required"}
	out, stderr, err := r.LDB.Runner.Run(ctx, pass+"\n", "samba-tool", args...)
	if err != nil {
		return fmt.Errorf("domain trust create %s: %w: %s", realm, err, firstLine(stderr+out))
	}
	return nil
}

// trustCreds reads the remote admin username/password from spec.remote.joinSecretRef.
func (r *TrustReconciler) trustCreds(ctx context.Context, t *sambav1.SambaTrust) (string, string, error) {
	name := t.Spec.Remote.JoinSecretRef.Name
	if name == "" {
		return "", "", secretMissing("spec.remote.joinSecretRef is required (remote admin allowed to create the trust)")
	}
	s := &corev1.Secret{}
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: name}, s); err != nil {
		return "", "", secretMissing(fmt.Sprintf("read trust secret %s: %v", name, err))
	}
	u, p := string(s.Data["username"]), string(s.Data["password"])
	if u == "" || p == "" {
		return "", "", secretMissing(fmt.Sprintf("trust secret %s needs username and password keys", name))
	}
	return u, p, nil
}

// finalizeTrust deletes the AD trust on CR deletion (unless DeletionPolicy is Orphan).
func (r *TrustReconciler) finalizeTrust(ctx context.Context, t *sambav1.SambaTrust) (bool, error) {
	return r.finalize(ctx, t, t.Spec.DeletionPolicy, func() error {
		realm := strings.ToLower(t.Spec.Remote.Realm)
		if err := r.deleteTrustAD(ctx, t, realm); err != nil {
			return err // keep the forward zone so a retry can still resolve the remote DCs
		}
		// The CR is going away; drop its auto-wired bind9 forward zone too (idempotent, best-effort).
		if r.TrustDNS != nil {
			_ = r.TrustDNS.RemoveForwardZone(ctx, realm)
		}
		return nil
	})
}

// deleteTrustAD removes the AD trust if it still exists. Missing trust, missing remote credential, or a
// "not found" from samba-tool are treated as success so teardown is never blocked forever.
func (r *TrustReconciler) deleteTrustAD(ctx context.Context, t *sambav1.SambaTrust, realm string) error {
	if out, _, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "domain", "trust", "list"); err == nil {
		if !strings.Contains(strings.ToLower(out), realm) {
			return nil
		}
	}
	user, pass, err := r.trustCreds(ctx, t)
	if err != nil {
		// Without the remote credential we cannot cleanly delete both sides; do not block teardown forever.
		return nil
	}
	args := []string{"domain", "trust", "delete", realm,
		"-U", user + "@" + strings.ToUpper(t.Spec.Remote.Realm), "--use-kerberos=required"}
	if out, stderr, err := r.LDB.Runner.Run(ctx, pass+"\n", "samba-tool", args...); err != nil {
		low := strings.ToLower(stderr + out)
		if strings.Contains(low, "not found") || strings.Contains(low, "no such") {
			return nil
		}
		return fmt.Errorf("domain trust delete %s: %w: %s", realm, err, firstLine(stderr+out))
	}
	return nil
}
