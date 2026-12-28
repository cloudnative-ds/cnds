package directoryctl

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// UserReconciler applies SambaUser resources. Only declared attributes are enforced.
type UserReconciler struct{ *Env }

func (r *UserReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	u := &sambav1.SambaUser{}
	if err := r.Client.Get(ctx, req.NamespacedName, u); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(u.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if gone, err := r.finalize(ctx, u, u.Spec.DeletionPolicy, func() error { return r.removeByGUID(ctx, u.Status.ObjectGUID) }); gone || err != nil {
		return ctrl.Result{}, err
	}
	before := u.Status.DeepCopy()
	err := r.apply(ctx, u)
	res := r.result(&u.Status.Conditions, u.Generation, err)
	u.Status.ObservedGeneration = u.Generation
	if !equality.Semantic.DeepEqual(before, &u.Status) {
		if uerr := r.Client.Status().Update(ctx, u); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

// descriptiveAttrs are the optional text attributes managed when present in the spec.
func descriptiveAttrs(u *sambav1.SambaUser) map[string]string {
	m := map[string]string{}
	if u.Spec.DisplayName != nil {
		m["displayName"] = *u.Spec.DisplayName
	}
	if u.Spec.Description != nil {
		m["description"] = *u.Spec.Description
	}
	if u.Spec.Mail != nil {
		m["mail"] = *u.Spec.Mail
	}
	return m
}

func (r *UserReconciler) apply(ctx context.Context, u *sambav1.SambaUser) error {
	parent, err := r.ouDN(ctx, u.Spec.OURef)
	if err != nil {
		return err
	}
	dn := "CN=" + directory.EscapeRDN(u.Spec.SAMAccountName) + "," + parent
	cur, err := r.track(ctx, &u.Status.DirectoryStatus, dn, u.Annotations[sambav1.AnnotationAdopt] == "true",
		"displayName", "description", "mail", "servicePrincipalName", "userAccountControl", "msDS-AllowedToDelegateTo", "accountExpires")
	if err != nil {
		return err
	}
	upn := u.Spec.SAMAccountName + "@" + r.Zone
	if cur == nil {
		attrs := map[string][]string{
			"objectClass":       {"user"},
			"sAMAccountName":    {u.Spec.SAMAccountName},
			"userPrincipalName": {upn},
		}
		for k, v := range descriptiveAttrs(u) {
			attrs[k] = []string{v}
		}
		if err := r.LDB.Modify(ctx, directory.NewAdd(dn, attrs)); err != nil {
			return err
		}
		if err := r.recordGUID(ctx, &u.Status.DirectoryStatus, dn); err != nil {
			return err
		}
		e, err := r.LDB.ByGUID(ctx, u.Status.ObjectGUID,
			"displayName", "description", "mail", "servicePrincipalName", "userAccountControl", "msDS-AllowedToDelegateTo", "accountExpires")
		if err != nil {
			return err
		}
		cur = &e
	}
	if !strings.EqualFold(parentOf(cur.DN), parent) {
		if err := r.LDB.Rename(ctx, cur.DN, rdnOf(cur.DN)+","+parent); err != nil {
			return err
		}
		u.Status.DN = rdnOf(cur.DN) + "," + parent
		cur.DN = u.Status.DN
	}
	for name, want := range descriptiveAttrs(u) {
		if cur.First(name) != want {
			if err := r.LDB.Modify(ctx, directory.NewModify(cur.DN, directory.Change{Op: "replace", Attr: name, Values: []string{want}})); err != nil {
				return err
			}
		}
	}
	if err := r.applyPassword(ctx, u, cur.DN); err != nil {
		return err
	}
	if err := r.enforceSPNs(ctx, u, cur); err != nil {
		return err
	}
	if err := r.enforceAccountControl(ctx, u, cur); err != nil {
		return err
	}
	if err := r.enforceAccountExpires(ctx, u, cur); err != nil {
		return err
	}
	if err := r.enforceDelegation(ctx, u, cur); err != nil {
		return err
	}
	return r.exportKeytab(ctx, u)
}

// enforceDelegation reconciles the account's Kerberos delegation to spec.delegation (absent = unmanaged).
// Constrained-delegation targets (msDS-AllowedToDelegateTo) are a plain multi-valued attribute set via LDB;
// protocol transition is a userAccountControl bit handled in enforceAccountControl; resource-based delegation
// (msDS-AllowedToActOnBehalfOfOtherIdentity) is a security descriptor, so it is reconciled through
// `samba-tool delegation add-principal/del-principal`, which builds the descriptor from the principals' SIDs.
func (r *UserReconciler) enforceDelegation(ctx context.Context, u *sambav1.SambaUser, cur *directory.Entry) error {
	d := u.Spec.Delegation
	if d == nil {
		return nil
	}
	// 1. Constrained delegation targets (msDS-AllowedToDelegateTo).
	if !sameFold(cur.Attrs["msds-allowedtodelegateto"], d.AllowedToDelegateTo) {
		var ch directory.Change
		if len(d.AllowedToDelegateTo) == 0 {
			ch = directory.Change{Op: "delete", Attr: "msDS-AllowedToDelegateTo"}
		} else {
			ch = directory.Change{Op: "replace", Attr: "msDS-AllowedToDelegateTo", Values: d.AllowedToDelegateTo}
		}
		if err := r.LDB.Modify(ctx, directory.NewModify(cur.DN, ch)); err != nil {
			return fmt.Errorf("msDS-AllowedToDelegateTo: %w", err)
		}
	}
	// 2. Resource-based constrained delegation (RBCD) principals.
	return r.enforceRBCD(ctx, u.Spec.SAMAccountName, d.AllowedToActOnBehalfOf)
}

// enforceRBCD reconciles msDS-AllowedToActOnBehalfOfOtherIdentity to exactly the declared principals, using
// samba-tool so the security descriptor is built (and SIDs resolved) correctly. The account is addressed by
// sAMAccountName; a machine account's name carries a trailing '$'.
func (r *UserReconciler) enforceRBCD(ctx context.Context, account string, want []string) error {
	out, _, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "delegation", "show", account)
	if err != nil {
		return fmt.Errorf("delegation show %s: %w", account, err)
	}
	current := parseRBCDPrincipals(out)
	wantSet := map[string]bool{}
	for _, p := range want {
		wantSet[strings.ToLower(strings.TrimSuffix(p, "$"))] = true
		if !rbcdContains(current, p) {
			// add-principal is idempotent in intent: "already present" means the desired state is reached
			// (the parse of `show` can lag the actual descriptor), so treat it as success.
			if o, e, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "delegation", "add-principal", account, p); err != nil && !rbcdAlreadyPresent(e+o) {
				return fmt.Errorf("delegation add-principal %s %s: %w: %s", account, p, err, firstLine(e+o))
			}
		}
	}
	for _, p := range current {
		if !wantSet[strings.ToLower(strings.TrimSuffix(p, "$"))] {
			if o, e, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "delegation", "del-principal", account, p); err != nil && !rbcdAlreadyGone(e+o) {
				return fmt.Errorf("delegation del-principal %s %s: %w: %s", account, p, err, firstLine(e+o))
			}
		}
	}
	return nil
}

// parseRBCDPrincipals extracts the principals already allowed by RBCD from `samba-tool delegation show`.
// The tool prints them as the attribute's DN values, e.g.
//
//	msDS-AllowedToActOnBehalfOfOtherIdentity: CN=websvc,CN=Managed Service Accounts,DC=corp,...
//
// We return the leading CN of each (compared to the declared sAMAccountName, trailing '$' ignored).
func parseRBCDPrincipals(show string) []string {
	var out []string
	for line := range strings.SplitSeq(show, "\n") {
		l := strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(l), "msds-allowedtoactonbehalfofotheridentity:") {
			continue
		}
		dn := strings.TrimSpace(l[strings.Index(l, ":")+1:])
		if cn := cnOf(dn); cn != "" {
			out = append(out, cn)
		}
	}
	return out
}

// cnOf returns the value of the leading CN= component of a DN ("CN=websvc,CN=...," -> "websvc").
func cnOf(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	if i := strings.Index(strings.ToLower(first), "cn="); i >= 0 {
		return strings.TrimSpace(first[i+3:])
	}
	return ""
}

// rbcdAlreadyPresent reports whether an add-principal failed only because the ACE is already in the
// descriptor — the desired state, so a no-op for the reconcile.
func rbcdAlreadyPresent(out string) bool {
	return strings.Contains(strings.ToLower(out), "already present")
}

// rbcdAlreadyGone reports whether a del-principal failed only because the ACE was not in the descriptor.
func rbcdAlreadyGone(out string) bool {
	s := strings.ToLower(out)
	return strings.Contains(s, "not present") || strings.Contains(s, "no such") || strings.Contains(s, "not found") || strings.Contains(s, "unable to find")
}

// rbcdContains compares sAMAccountNames case-insensitively, ignoring a trailing '$' (machine accounts).
func rbcdContains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(strings.TrimSuffix(x, "$"), strings.TrimSuffix(v, "$")) {
			return true
		}
	}
	return false
}

// userAccountControl bits (MS-ADTS 2.2.16).
const (
	uacNormalAccount         = 0x0200
	uacAccountDisable        = 0x0002
	uacPasswdNotReqd         = 0x0020
	uacDontExpirePassword    = 0x10000
	uacSmartcardRequired     = 0x40000   // UF_SMARTCARD_REQUIRED (interactive logon must use a smartcard)
	uacTrustedToAuthForDeleg = 0x1000000 // UF_TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION (S4U2Self / protocol transition)
)

// enforceAccountControl keeps the account a normal, enabled account and, when the flags block is present,
// enforces the managed bits while preserving the others.
func (r *UserReconciler) enforceAccountControl(ctx context.Context, u *sambav1.SambaUser, cur *directory.Entry) error {
	want := parseInt(cur.First("userAccountControl"))
	want |= uacNormalAccount
	want &^= uacAccountDisable // enabled by default once the password is set
	want &^= uacPasswdNotReqd  // the operator always sets a password
	if f := u.Spec.Flags; f != nil {
		if f.Disabled {
			want |= uacAccountDisable
		}
		if f.PasswordNeverExpires {
			want |= uacDontExpirePassword
		} else {
			want &^= uacDontExpirePassword
		}
		if f.SmartcardRequired {
			want |= uacSmartcardRequired
		} else {
			want &^= uacSmartcardRequired
		}
	}
	// Protocol transition (S4U2Self) is a userAccountControl bit, managed only when a delegation block is present.
	if d := u.Spec.Delegation; d != nil {
		if d.ProtocolTransition {
			want |= uacTrustedToAuthForDeleg
		} else {
			want &^= uacTrustedToAuthForDeleg
		}
	}
	if want == parseInt(cur.First("userAccountControl")) {
		return nil
	}
	return r.LDB.Modify(ctx, directory.NewModify(cur.DN,
		directory.Change{Op: "replace", Attr: "userAccountControl", Values: []string{itoa(want)}}))
}

// enforceSPNs enforces the declared set of servicePrincipalName (case-insensitive). An absent list leaves them untouched.
func (r *UserReconciler) enforceSPNs(ctx context.Context, u *sambav1.SambaUser, cur *directory.Entry) error {
	if u.Spec.ServicePrincipalNames == nil {
		return nil
	}
	if sameFold(cur.Attrs["serviceprincipalname"], u.Spec.ServicePrincipalNames) {
		return nil
	}
	return r.LDB.Modify(ctx, directory.NewModify(cur.DN,
		directory.Change{Op: "replace", Attr: "servicePrincipalName", Values: u.Spec.ServicePrincipalNames}))
}

func sameFold(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	norm := func(in []string) []string {
		out := make([]string, len(in))
		for i, v := range in {
			out[i] = strings.ToLower(v)
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(norm(a), norm(b))
}

// fingerprint is a keyed HMAC of the Secret value. The key lives on the DC volume, so the fingerprint
// in the status cannot be checked offline. It never contains the value itself.
func (r *UserReconciler) fingerprint(value []byte) string {
	mac := hmac.New(sha256.New, r.HMACKey)
	mac.Write(value)
	return hex.EncodeToString(mac.Sum(nil))
}

// applyPassword reads the Secret by name and writes unicodePwd only when the fingerprint changed, so a
// steady Secret does not rewrite pwdLastSet on every loop.
func (r *UserReconciler) applyPassword(ctx context.Context, u *sambav1.SambaUser, dn string) error {
	ref := u.Spec.PasswordSecretRef
	key := ref.Key
	if key == "" {
		key = "password"
	}
	sec := &corev1.Secret{}
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: ref.Name}, sec); err != nil {
		if apierrors.IsNotFound(err) {
			return secretMissing("secret " + ref.Name + " not found")
		}
		return err
	}
	value, ok := sec.Data[key]
	if !ok || len(value) == 0 {
		return secretMissing("key " + key + " missing in secret " + ref.Name)
	}
	fp := r.fingerprint(value)
	if fp == u.Status.PasswordHash { // #nosec G409 -- fingerprint drift check (password change detection), not a secret comparison
		return nil
	}
	// First adoption of a pre-existing account: do NOT rewrite the password. The adopt contract asserts the
	// managed Secret already matches the account, and re-setting an identical password is rejected by AD's
	// history / minimum-age checks (ldbmodify exits 53, UNWILLING_TO_PERFORM). Record the fingerprint so a later
	// Secret change still rotates it normally.
	if u.Status.PasswordHash == "" && u.Annotations[sambav1.AnnotationAdopt] == "true" {
		u.Status.PasswordHash = fp
		return nil
	}
	ldif := directory.NewModify(dn, directory.Change{Op: "replace", Attr: "unicodePwd", Values: []string{directory.UnicodePwd(string(value))}})
	if err := r.LDB.Modify(ctx, ldif); err != nil {
		// Never let the Secret value reach the status or an error message.
		return errors.New("set password: " + strings.ReplaceAll(err.Error(), string(value), "<redacted>"))
	}
	// MustChangePassword: a fresh unicodePwd sets pwdLastSet to "now"; force it back to 0 so the user must
	// change at next logon. Coupled to the password write (fp changed), so the user's own change — which moves
	// pwdLastSet off 0 — is never re-forced on a steady Secret.
	if f := u.Spec.Flags; f != nil && f.MustChangePassword {
		if err := r.LDB.Modify(ctx, directory.NewModify(dn, directory.Change{Op: "replace", Attr: "pwdLastSet", Values: []string{"0"}})); err != nil {
			return errors.New("force password change at next logon: " + err.Error())
		}
	}
	u.Status.PasswordHash = fp
	return nil
}

// adFileTimeNever is the AD "never expires" sentinel for accountExpires (0x7FFFFFFFFFFFFFFF).
const adFileTimeNever = "9223372036854775807"

// enforceAccountExpires sets the accountExpires attribute (AD FILETIME: 100ns ticks since 1601-01-01).
// Absent flag or nil time = never. Idempotent: writes only when the value differs.
func (r *UserReconciler) enforceAccountExpires(ctx context.Context, u *sambav1.SambaUser, cur *directory.Entry) error {
	want := adFileTimeNever
	if f := u.Spec.Flags; f != nil && f.AccountExpires != nil {
		// Unix seconds → AD FILETIME: (secs + 11644473600) * 10^7.
		want = strconv.FormatInt((f.AccountExpires.Unix()+11644473600)*10000000, 10)
	}
	got := strings.TrimSpace(cur.First("accountExpires"))
	// AD stores "never" as either 0 or 0x7FFF...; treat "0" as never too so we don't churn.
	if got == want || (want == adFileTimeNever && (got == "0" || got == "")) {
		return nil
	}
	return r.LDB.Modify(ctx, directory.NewModify(cur.DN,
		directory.Change{Op: "replace", Attr: "accountExpires", Values: []string{want}}))
}

func parseInt(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func itoa(n int) string { return strconv.Itoa(n) }
