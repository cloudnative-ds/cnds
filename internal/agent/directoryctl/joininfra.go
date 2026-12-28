package directoryctl

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// JoinReport carries join-infra readiness from the directory layer up to the agent status (S-08). It is
// written only by the PDC holder's JoinInfraReconciler and read by Agent.Status(), so the operator learns
// readiness and the real createcomputer path through the existing /status channel.
type JoinReport struct {
	mu     sync.Mutex
	ready  bool
	path   string
	errMsg string
}

func (r *JoinReport) set(ready bool, path, errMsg string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ready, r.path, r.errMsg = ready, path, errMsg
}

// Get returns the readiness, the createcomputer path, and any error.
func (r *JoinReport) Get() (bool, string, string) {
	if r == nil {
		return false, "", ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ready, r.path, r.errMsg
}

// JoinInfraReconciler creates and maintains the join infrastructure (EnsureJoinInfra) on the PDC holder — the
// single directory writer (S-04), so the objects are created once, by one agent. It runs on the SambaDomain.
type JoinInfraReconciler struct{ *Env }

func (r *JoinInfraReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	d := &sambav1.SambaDomain{}
	if err := r.Client.Get(ctx, req.NamespacedName, d); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	// Only the PDC holder (the single directory writer, S-04) reports join-infra readiness, so there is one
	// authoritative source; a non-writer leaves the report untouched (when the writer moves, the operator
	// reads the new holder's status and must not tear down a pod it already created).
	if d.Name != r.Domain || !r.isDirectoryWriter(ctx) {
		return ctrl.Result{}, nil
	}
	path, err := r.MachinesCreateComputerPath(ctx)
	if err != nil {
		r.Join.set(false, "", err.Error())
		return ctrl.Result{}, err
	}
	// Report the state observed BEFORE healing, so a Secret or account deleted out of band makes readiness
	// fall to false for a cycle (the operator must not create a pod against an absent Secret) even though the
	// heal below recreates it. EnsureJoinInfra also re-asserts the ACL each pass.
	present := r.joinInfraPresent(ctx)
	if err := r.EnsureJoinInfra(ctx); err != nil {
		r.Join.set(false, path, err.Error())
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
	}
	r.Join.set(present, path, "")
	if r.AdminExpiry != nil {
		if err := r.ensureAdminPasswordPolicy(ctx, d); err != nil {
			return ctrl.Result{}, err
		}
	}
	// Short-lived join credentials for co-located RODCs (SambaDomainRO) whose initial join is pending. The
	// controller annotates the domain while an RODC is unjoined and deletes the Secret once it joins.
	if err := r.ensureRODCJoinSecrets(ctx, d); err != nil {
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
	}
	if err := r.ensureComputerRedirect(ctx, d); err != nil {
		// The target OU may not be Ready yet (or a transient directory error): retry without disturbing the
		// join-infra readiness reported above (the redirect is independent of the join account/OU/Secret).
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil
	}
	if !present {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil // just healed; report ready next pass
	}
	return ctrl.Result{RequeueAfter: r.Resync}, nil
}

// ensureAdminPasswordPolicy handles the Administrator account's password lifetime (R-06 sibling). When the
// operator generated the password (no adminPasswordSecretRef), Administrator is a de-facto service account —
// used by backup, restore and Detached join — so it is set DONT_EXPIRE_PASSWORD, or it dies at the domain's
// max password age (42 days by default) and those stop silently. When the admin provided the password, their
// rotation policy is left untouched; the expiry is only reported so the operator can warn before it lapses.
func (r *JoinInfraReconciler) ensureAdminPasswordPolicy(ctx context.Context, d *sambav1.SambaDomain) error {
	es, err := r.LDB.Search(ctx, r.BaseDN, "sub", "(sAMAccountName=Administrator)", "userAccountControl", "msDS-UserPasswordExpiryTimeComputed")
	if err != nil || len(es) == 0 {
		return err
	}
	if d.Spec.AdminPasswordSecretRef == nil {
		cur := parseInt(es[0].First("userAccountControl"))
		if want := cur | uacDontExpirePassword; want != cur {
			if err := r.LDB.Modify(ctx, directory.NewModify(es[0].DN,
				directory.Change{Op: "replace", Attr: "userAccountControl", Values: []string{itoa(want)}})); err != nil {
				return err
			}
		}
		r.AdminExpiry.Store(0) // generated and now never-expiring
		return nil
	}
	r.AdminExpiry.Store(int64(parseInt(es[0].First("msDS-UserPasswordExpiryTimeComputed"))))
	return nil
}

// joinInfraPresent reports whether the join account and the <domain>-join Secret both currently exist and are
// ours — the parts the operator depends on to join a member (the Secret to mount, the account to join as).
func (r *JoinInfraReconciler) joinInfraPresent(ctx context.Context) bool {
	es, err := r.LDB.Search(ctx, r.BaseDN, "sub", "(sAMAccountName="+directory.EscapeFilter(JoinAccountName)+")", "description")
	if err != nil || len(es) == 0 || es[0].First("description") != joinInfraMarker {
		return false
	}
	s := &corev1.Secret{}
	if err := r.Reader.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: r.JoinSecretName()}, s); err != nil {
		return false
	}
	return s.Labels["app.kubernetes.io/managed-by"] == "cnds"
}

// Join infrastructure (S-08): rather than hand the Administrator password to every file server for its
// domain join, the operator joins members through a dedicated, least-privilege account. The agent of the
// PDC holder (single writer, S-04) creates, in Active Directory and credential-free on sam.ldb:
//   - a "machines" OU under the configured root OU, where joined member computers land;
//   - a join account (cnds-joiner) whose password lives in the <domain>-join Secret;
//   - an ACL on the machines OU granting the join account only "create child = computer". The creator of a
//     computer object owns it (CREATOR OWNER), which is enough to finish an initial join; the account can
//     neither delete nor reset the password of machines it did not just create, so a leak cannot take over
//     the other file servers of the OU.
//
// Pre-existing objects of the same name that cnds did not create are NOT adopted (they raise a conflict,
// like S-18): the ACL and the shared password are only ever placed on objects the agent owns.
const (
	JoinAccountName   = "cnds-joiner"
	machinesOUName    = "machines"
	joinInfraMarker   = "cnds join infrastructure" // description stamped on objects we own
	computerClassGUID = "bf967a86-0de6-11d0-a285-00aa003049e2"
)

// JoinSecretName is the Secret holding the join account's password for this domain.
func (e *Env) JoinSecretName() string { return e.Domain + "-join" }

// computersWKOPrefix is the binding, on the domain head's wellKnownObjects, of the "Computers" well-known
// object GUID (AA312825-...) to its container DN. This is the AD `redircmp` target: new computer accounts
// created without an explicit parent (a Windows domain join, `net ads join` without createcomputer=) land
// in whatever DN this points at. Proven live that Samba honours it for default placement.
const computersWKOPrefix = "B:32:AA312825768811D1ADED00C04FD8D5CD:"

// ensureComputerRedirect repoints the Computers well-known object at spec.directory.defaultComputerOURef so
// machines joined without an explicit OU land in that OU and receive its linked GPOs (gpo-ou-findings #2).
// Read-compare-write: it writes only on drift. It acts only when the ref is set — clearing it leaves the
// current container untouched (house style: never change an existing domain silently, like MachineAccountQuota).
func (r *JoinInfraReconciler) ensureComputerRedirect(ctx context.Context, d *sambav1.SambaDomain) error {
	ref := d.Spec.Directory.DefaultComputerOURef
	if ref == nil {
		return nil
	}
	ou := &sambav1.SambaOrganizationalUnit{}
	if err := r.Client.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: ref.Name}, ou); err != nil {
		return fmt.Errorf("default computer OU %s: %w", ref.Name, err)
	}
	if ou.Status.DN == "" || !meta.IsStatusConditionTrue(ou.Status.Conditions, "Ready") {
		return fmt.Errorf("default computer OU %s is not ready", ref.Name)
	}
	return r.applyComputerRedirect(ctx, ou.Status.DN)
}

// applyComputerRedirect sets the Computers well-known object to targetDN, writing only on drift.
func (r *JoinInfraReconciler) applyComputerRedirect(ctx context.Context, targetDN string) error {
	cur, err := r.currentComputersContainer(ctx)
	if err != nil {
		return err
	}
	if strings.EqualFold(cur, targetDN) {
		return nil
	}
	// A wellKnownObjects value is a single multi-valued attribute: repoint by deleting the exact current
	// binding and adding the new one in one modify (a bare "replace" would drop the other well-known objects).
	ldif := fmt.Sprintf("dn: %s\nchangetype: modify\ndelete: wellKnownObjects\nwellKnownObjects: %s%s\n-\nadd: wellKnownObjects\nwellKnownObjects: %s%s\n-\n",
		r.BaseDN, computersWKOPrefix, cur, computersWKOPrefix, targetDN)
	if err := r.LDB.Modify(ctx, ldif); err != nil {
		return fmt.Errorf("redirect default computer container to %s: %w", targetDN, err)
	}
	return nil
}

// currentComputersContainer returns the DN the Computers well-known object currently binds to.
func (r *JoinInfraReconciler) currentComputersContainer(ctx context.Context) (string, error) {
	es, err := r.LDB.Search(ctx, r.BaseDN, "base", "(objectClass=*)", "wellKnownObjects")
	if err != nil {
		return "", err
	}
	for _, e := range es {
		for _, v := range e.Attrs["wellknownobjects"] {
			if after, ok := strings.CutPrefix(v, computersWKOPrefix); ok {
				return after, nil
			}
		}
	}
	return "", fmt.Errorf("computers well-known object not found on %s", r.BaseDN)
}

// MachinesCreateComputerPath is the `net ads join createcomputer=` value: a slash-separated path descending
// from the domain root (NOT a DN), e.g. "cnds/machines".
func (e *Env) MachinesCreateComputerPath(ctx context.Context) (string, error) {
	root, err := e.rootOUName(ctx)
	if err != nil {
		return "", err
	}
	return root + "/" + machinesOUName, nil
}

func (e *Env) rootOUName(ctx context.Context) (string, error) {
	dn, err := e.RootDN(ctx) // OU=<root>,<base>
	if err != nil {
		return "", err
	}
	return unescape(strings.TrimPrefix(splitDN(dn)[0], "OU=")), nil
}

// EnsureJoinInfra makes the machines OU, the join account and its ACL and Secret present. It is idempotent
// and safe to call on every reconcile; it writes only objects it owns.
func (e *Env) EnsureJoinInfra(ctx context.Context) error {
	root, err := e.RootDN(ctx)
	if err != nil {
		return err
	}
	if _, err := e.EnsureRootOU(ctx); err != nil {
		return err
	}
	machinesDN := "OU=" + directory.EscapeRDN(machinesOUName) + "," + root
	if err := e.ensureOwnedOU(ctx, machinesDN, machinesOUName); err != nil {
		return err
	}
	sid, err := e.ensureJoinAccount(ctx)
	if err != nil {
		return err
	}
	if err := e.ensureCreateComputerACL(ctx, machinesDN, sid); err != nil {
		return err
	}
	if err := e.ensureJoinAccountNeverExpires(ctx); err != nil {
		return err
	}
	return nil
}

// ensureJoinAccountNeverExpires sets DONT_EXPIRE_PASSWORD on the join account (R-06). `samba-tool user
// create` makes a normal account whose password expires at the domain's maximum age (42 days by default);
// past that the joiner's kinit fails and no member can join or rejoin — an outage the short-lived e2e tests
// never reach. Idempotent read-compare-write, so it also converges already-provisioned joiners.
func (e *Env) ensureJoinAccountNeverExpires(ctx context.Context) error {
	es, err := e.LDB.Search(ctx, e.BaseDN, "sub", "(sAMAccountName="+directory.EscapeFilter(JoinAccountName)+")", "userAccountControl")
	if err != nil || len(es) == 0 {
		return err
	}
	cur := parseInt(es[0].First("userAccountControl"))
	want := cur | uacDontExpirePassword
	if want == cur {
		return nil
	}
	return e.LDB.Modify(ctx, directory.NewModify(es[0].DN,
		directory.Change{Op: "replace", Attr: "userAccountControl", Values: []string{itoa(want)}}))
}

// ensureOwnedOU creates an OU stamped with the cnds marker, or verifies an existing one carries it
// (no silent adoption of a foreign OU of the same name — S-18).
func (e *Env) ensureOwnedOU(ctx context.Context, dn, ou string) error {
	es, err := e.LDB.Search(ctx, dn, "base", "", "description")
	if err == nil && len(es) > 0 {
		if es[0].First("description") != joinInfraMarker {
			return conflict(fmt.Sprintf("%s already exists and is not managed by cnds; not adopting it", dn))
		}
		return nil
	}
	return e.LDB.Add(ctx, directory.NewAdd(dn, map[string][]string{
		"objectClass": {"organizationalUnit"}, "ou": {ou}, "description": {joinInfraMarker},
	}))
}

// ensureJoinAccount creates the join account with a random password (stored in the <domain>-join Secret), or
// verifies an existing one is ours, and returns its objectSid (for the ACL). It finds the account by
// sAMAccountName wherever it lives (samba-tool user create places it under CN=Users), not at a fixed DN.
func (e *Env) ensureJoinAccount(ctx context.Context) (string, error) {
	filter := "(sAMAccountName=" + directory.EscapeFilter(JoinAccountName) + ")"
	es, err := e.LDB.Search(ctx, e.BaseDN, "sub", filter, "description", "objectSid")
	if err != nil {
		return "", err
	}
	if len(es) > 0 {
		if es[0].First("description") != joinInfraMarker {
			return "", conflict(fmt.Sprintf("account %s already exists and is not managed by cnds; not adopting it", es[0].DN))
		}
		// Ours: make sure the password is captured in the Secret (reset it if the Secret was lost).
		if err := e.ensureJoinSecret(ctx); err != nil {
			return "", err
		}
		return es[0].First("objectSid"), nil
	}
	pw, err := randomPassword()
	if err != nil {
		return "", err
	}
	// Create the account (only when absent). samba-tool reads the password from argv here — acceptable for a
	// generated, domain-local credential immediately written to a Secret.
	if _, stderr, err := e.LDB.Runner.Run(ctx, "", "samba-tool", "user", "create", JoinAccountName, pw,
		"-H", e.LDB.URL, "--description="+joinInfraMarker); err != nil {
		return "", fmt.Errorf("create join account: %w: %s", err, firstLine(stderr))
	}
	es, err = e.LDB.Search(ctx, e.BaseDN, "sub", filter, "objectSid")
	if err != nil || len(es) == 0 {
		return "", fmt.Errorf("join account not found right after creation")
	}
	if err := e.writeJoinSecret(ctx, pw); err != nil {
		return "", err
	}
	return es[0].First("objectSid"), nil
}

// ensureJoinSecret makes sure the <domain>-join Secret holds a usable password for the already-existing join
// account. Present and ours: left as is. Missing: the account's password is reset and the new one stored
// (this self-heals a prior run that created the account but failed before writing the Secret). A foreign
// Secret of that name is refused (S-03).
func (e *Env) ensureJoinSecret(ctx context.Context) error {
	existing := &corev1.Secret{}
	switch err := e.Reader.Get(ctx, types.NamespacedName{Namespace: e.Namespace, Name: e.JoinSecretName()}, existing); {
	case err == nil:
		if existing.Labels["app.kubernetes.io/managed-by"] != "cnds" {
			return fmt.Errorf("secret %s exists and is not managed by cnds; refusing to use it", e.JoinSecretName())
		}
		return nil
	case !apierrors.IsNotFound(err):
		return err
	}
	pw, err := randomPassword()
	if err != nil {
		return err
	}
	if _, stderr, err := e.LDB.Runner.Run(ctx, "", "samba-tool", "user", "setpassword", JoinAccountName,
		"--newpassword="+pw, "-H", e.LDB.URL); err != nil {
		return fmt.Errorf("reset join account password: %w: %s", err, firstLine(stderr))
	}
	return e.writeJoinSecret(ctx, pw)
}

// ensureCreateComputerACL grants the join account "create child = computer" on the machines OU, and nothing
// else. Idempotent: samba-tool dsacl set merges the ACE.
func (e *Env) ensureCreateComputerACL(ctx context.Context, machinesDN, joinerSID string) error {
	if joinerSID == "" {
		return fmt.Errorf("join account SID unknown")
	}
	// (OA;;CC;<computer-class-guid>;;<sid>): allow this account to Create Child objects of class computer
	// directly in the machines OU. No inheritance, no other right.
	sddl := fmt.Sprintf("(OA;;CC;%s;;%s)", computerClassGUID, joinerSID)
	if _, stderr, err := e.LDB.Runner.Run(ctx, "", "samba-tool", "dsacl", "set",
		"--objectdn="+machinesDN, "--sddl="+sddl, "-H", e.LDB.URL); err != nil {
		return fmt.Errorf("set create-computer ACL: %w: %s", err, firstLine(stderr))
	}
	return nil
}

// writeJoinSecret stores the join account's password, refusing to overwrite a Secret of this name that
// CNDS does not own (S-03). An existing Secret of ours is REFRESHED (delete + recreate), not skipped: it is
// only ever called on account creation or when the Secret is missing, and the account's password may differ
// from a stale Secret — e.g. a domain rebuilt on a fresh volume (new account + password) while this Secret
// survived in etcd. Skipping the write there left the stale password and made every member fail at kinit.
// The refresh is delete+create, never patch/update: the agent is granted only get/create/delete on Secrets
// (an update response would echo the content).
func (e *Env) writeJoinSecret(ctx context.Context, password string) error {
	name := e.JoinSecretName()
	key := types.NamespacedName{Namespace: e.Namespace, Name: name}
	existing := &corev1.Secret{}
	switch err := e.Reader.Get(ctx, key, existing); {
	case err == nil:
		if existing.Labels["app.kubernetes.io/managed-by"] != "cnds" {
			return fmt.Errorf("secret %s exists and is not managed by cnds; refusing to overwrite", name)
		}
		if derr := e.Client.Delete(ctx, existing); derr != nil && !apierrors.IsNotFound(derr) {
			return derr
		}
		// fall through to Create below with the current password
	case !apierrors.IsNotFound(err):
		return err
	}
	return e.Client.Create(ctx, &corev1.Secret{
		Name: name, Namespace: e.Namespace,
		Labels: map[string]string{"app.kubernetes.io/name": "samba-join", "app.kubernetes.io/managed-by": "cnds"},
		Type:   corev1.SecretTypeOpaque,
		Data:   map[string][]byte{"username": []byte(JoinAccountName), "password": []byte(password)},
	})
}

func randomPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// Mixed classes so it satisfies the default AD complexity policy.
	return "Aa1!" + base64.RawURLEncoding.EncodeToString(b), nil
}
