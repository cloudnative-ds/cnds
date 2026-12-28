package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// hashConnFacts fingerprints the non-secret connection facts so the connection Secret is recreated only
// when they actually change (Q-07). The bind password is deliberately excluded — it must stay stable.
func hashConnFacts(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])[:16]
}

// SambaServiceAccountReconciler provisions a read-only directory bind account and a single connection Secret
// an external identity provider / RADIUS / LDAP app can consume. It is a thin layer over SambaUser:
// the in-DC agent does every directory write and the operator never reads a Secret.
type SambaServiceAccountReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambaserviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambaserviceaccounts/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambaserviceaccounts/finalizers,verbs=update
// +kubebuilder:rbac:groups=cnds.dev,resources=sambausers,verbs=get;list;watch;create;update;patch;delete

func (r *SambaServiceAccountReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	sa := &sambav1.SambaServiceAccount{}
	if err := r.Get(ctx, req.NamespacedName, sa); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	dom := &sambav1.SambaDomain{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: sa.Namespace, Name: sa.Spec.DomainRef.Name}, dom); err != nil {
		return r.fail(ctx, sa, "DomainNotFound", fmt.Sprintf("resolving domain %q: %v", sa.Spec.DomainRef.Name, err))
	}
	url, bindUser, bindDN, baseDN := connectionFacts(sa.Spec.SAMAccountName, dom.Spec.Realm, dom.Spec.Directory.RootOU, sa.Spec.LDAPURL)
	realm := dom.Spec.Realm

	// Connection Secret: created once with a generated bind password, so the password (and thus the account
	// credential) stays stable across reconciles. The operator writes it and never reads it back (decision
	// 0013); the managed SambaUser below sources the account password from this same Secret.
	// The non-secret facts (url/bindUser/bindDN/baseDN/realm) can change (spec.ldapURL, samAccountName, the
	// domain's RootOU). The operator can neither read nor update a Secret (0013), so on a facts change it
	// deletes and recreates it (Q-07, like the S-02/S-19 migrations), gated on a fingerprint so a steady
	// account never churns. This also rotates the bind password — the managed SambaUser re-applies it from
	// the same Secret — which is acceptable on a rare facts change.
	factsHash := hashConnFacts(url, bindUser, bindDN, baseDN, realm)
	if sa.Status.ConnectionHash != "" && sa.Status.ConnectionHash != factsHash {
		// R-01: delete ONLY the Secret we created, by the UID recorded at creation — never by name alone
		// (spec.secretName could point at a Secret we do not own). No recorded UID means no blind delete.
		if uid := sa.Status.ConnectionSecretUID; uid != "" {
			u := types.UID(uid)
			stale := &corev1.Secret{Name: sa.Spec.SecretName, Namespace: sa.Namespace}
			if err := r.Delete(ctx, stale, client.Preconditions{UID: &u}); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
				return ctrl.Result{}, fmt.Errorf("connection secret migrate (delete): %w", err)
			}
		}
	}
	sec := &corev1.Secret{Name: sa.Spec.SecretName, Namespace: sa.Namespace, Labels: map[string]string{"cnds.dev/service-account": sa.Name}}
	sec.Data = map[string][]byte{
		"url":          []byte(url),
		"bindUser":     []byte(bindUser),
		"bindDN":       []byte(bindDN),
		"bindPassword": []byte(randomPassword()),
		"baseDN":       []byte(baseDN),
		"realm":        []byte(realm),
	}
	if err := controllerutil.SetControllerReference(sa, sec, r.Scheme); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.Create(ctx, sec); err == nil {
		sa.Status.ConnectionSecretUID = string(sec.UID) // R-01: so a later migration deletes only our Secret
	} else if !apierrors.IsAlreadyExists(err) {
		return ctrl.Result{}, fmt.Errorf("connection secret: %w", err)
	}
	sa.Status.ConnectionHash = factsHash

	// Managed SambaUser: the in-DC agent creates the read-only account and applies the password from the
	// connection Secret. ServicePrincipalNames are optional (for SPNEGO consumers).
	su := &sambav1.SambaUser{Name: sa.Name, Namespace: sa.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, su, func() error {
		su.Labels = map[string]string{"cnds.dev/service-account": sa.Name}
		su.Spec.DomainRef = sambav1.LocalRef{Name: sa.Spec.DomainRef.Name}
		su.Spec.SAMAccountName = sa.Spec.SAMAccountName
		su.Spec.OURef = sa.Spec.OURef
		su.Spec.PasswordSecretRef = sambav1.SecretKeyRef{Name: sa.Spec.SecretName, Key: "bindPassword"}
		su.Spec.ServicePrincipalNames = sa.Spec.ServicePrincipalNames
		// A service account's password is generated and consumed by machines (keytab / LDAP bind), rotated by
		// the operator, not by a human — so it must not expire at the domain's max age (42 days by default),
		// which would otherwise break the IdP bind or gateway kinit silently (criterion b, sibling of R-06).
		su.Spec.Flags = &sambav1.UserFlags{PasswordNeverExpires: true}
		if sa.Spec.KeytabSecretName != "" {
			// Export the account's keytab (SPNEGO SSO for an IdP) to a separate Secret via the in-DC agent;
			// the operator never reads it.
			su.Spec.Keytab = &sambav1.UserKeytab{SecretName: sa.Spec.KeytabSecretName}
		}
		if sa.Spec.DeletionPolicy != "" {
			su.Spec.DeletionPolicy = sa.Spec.DeletionPolicy
		}
		desc := "CNDS service account (" + sa.Name + ")"
		su.Spec.Description = &desc
		return controllerutil.SetControllerReference(sa, su, r.Scheme)
	}); err != nil {
		return r.fail(ctx, sa, "AccountError", fmt.Sprintf("service account: %v", err))
	}

	sa.Status.SecretRef = sa.Spec.SecretName
	ready := meta.IsStatusConditionTrue(su.Status.Conditions, sambav1.ConditionReady)
	cond := metav1.Condition{Type: sambav1.ConditionReady, ObservedGeneration: sa.Generation}
	if ready {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionTrue, "Provisioned", "bind account and connection secret ready"
	} else {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "AccountPending", "waiting for the directory account to be created"
	}
	meta.SetStatusCondition(&sa.Status.Conditions, cond)
	sa.Status.ObservedGeneration = sa.Generation
	if err := r.Status().Update(ctx, sa); err != nil {
		return statusResult(err) // Q-13: a conflict is a clean requeue, not a logged error
	}
	if !ready {
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	return ctrl.Result{}, nil
}

func (r *SambaServiceAccountReconciler) fail(ctx context.Context, sa *sambav1.SambaServiceAccount, reason, msg string) (ctrl.Result, error) {
	meta.SetStatusCondition(&sa.Status.Conditions, metav1.Condition{
		Type: sambav1.ConditionReady, Status: metav1.ConditionFalse, Reason: reason, Message: msg, ObservedGeneration: sa.Generation,
	})
	sa.Status.ObservedGeneration = sa.Generation
	_ = r.Status().Update(ctx, sa)
	return ctrl.Result{RequeueAfter: shortWait}, nil
}

// connectionFacts derives the directory connection details an external consumer needs from the account name
// and the domain realm: the LDAP(S) URL (override or ldaps://<realm>:636), the UPN and DN bind identities,
// and the search base DN. Pure (no cluster access) so it is unit-tested directly.
func connectionFacts(sam, realm, rootOU, ldapURLOverride string) (url, bindUser, bindDN, baseDN string) {
	baseDN = realmToBaseDN(realm)
	bindUser = sam + "@" + strings.ToLower(realm)
	// The managed account lives under the domain's rootOU (OU=<rootOU>,<baseDN>), not CN=Users — the bindDN
	// must match where the agent actually places it. bindUser (the UPN) is the robust bind identity for any
	// IdP; bindDN is provided for LDAP clients that want a DN. (OURef is not reflected here; use the UPN.)
	if rootOU == "" {
		rootOU = "cnds"
	}
	bindDN = "CN=" + sam + ",OU=" + rootOU + "," + baseDN
	url = ldapURLOverride
	if url == "" {
		url = "ldaps://" + strings.ToLower(realm) + ":636"
	}
	return url, bindUser, bindDN, baseDN
}

func (r *SambaServiceAccountReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// NB: no Owns(&corev1.Secret{}) — the operator holds secrets create/delete only, never list/watch,
	// so watching Secrets here would wedge the manager's cache sync. The connection Secret
	// still carries an owner reference (set in Reconcile) for cascade deletion; it just isn't watched.
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaServiceAccount{}).
		Owns(&sambav1.SambaUser{}).
		Complete(r)
}
