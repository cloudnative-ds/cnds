package directoryctl

import (
	"context"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/api/meta"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// fsMarkerPrefix tags a machine account the agent has neutralized, recording which SambaFileServer it belongs
// to. After neutralization the joiner can no longer write the account, so this marker is tamper-proof and is
// the reliable provenance signal for the cleanup pass (the SD owner is no longer the joiner — S-08 phase 2b).
const fsMarkerPrefix = "cnds-fileserver="

// fsMarker is the provenance value stamped on a neutralized machine account. fsMarkerScope is the prefix the
// cleanup matches against (namespace/name, trailing slash included so "app" never prefix-matches "app2").
// The two MUST stay consistent — a drift would silently stop the cleanup recognizing its own accounts.
func fsMarker(ns, name, uid string) string {
	return fmt.Sprintf("%s%s/%s/%s", fsMarkerPrefix, ns, name, uid)
}
func fsMarkerScope(ns, name string) string { return fmt.Sprintf("%s%s/%s/", fsMarkerPrefix, ns, name) }

// FSJoinReconciler neutralizes the machine account of each Managed-domain file server once it has joined: the
// join account (cnds-joiner) creates the computer object and so inherits CREATOR OWNER control over it
// (owner + an explicit ACE with Delete/Control-Access/Write — S-08 finding). Left as is, a leaked joiner
// could reset or delete every file server it joined. The PDC holder's agent therefore, after the join,
// re-owns the account to Domain Admins and strips the joiner's ACEs (keeping the SELF ACEs the machine needs
// to rotate its own password and update DNS/SPN), and stamps a provenance marker. Idempotent and replayed
// every resync, so a missed event cannot leave an account un-neutralized.
type FSJoinReconciler struct{ *Env }

func (r *FSJoinReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	fs := &sambav1.SambaFileServer{}
	if err := r.Client.Get(ctx, req.NamespacedName, fs); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	// Only this Managed domain's file servers. External domains join with their own supplied account; the
	// agent never touches those (and never finalizes them).
	if fs.Spec.ExternalDomain != nil || fs.Spec.DomainRef == nil || fs.Spec.DomainRef.Name != r.Domain {
		return ctrl.Result{}, nil
	}
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}

	// Deletion ("orphelin pur"): the CR is gone for good, so the rejoin GC below never fires and the
	// joined machine account would be orphaned. Remove it, then drop our finalizer. Recognition is the same
	// three-signal check as the rejoin path; an account we cannot confirm as ours is left untouched and never
	// blocks the delete. A transient error keeps the finalizer so we retry rather than orphan the account.
	if !fs.DeletionTimestamp.IsZero() {
		if !controllerutil.ContainsFinalizer(fs, sambav1.FSMachineFinalizer) {
			return ctrl.Result{}, nil
		}
		if acctDN, ok, err := r.recognizedOwnAccount(ctx, fs, true); err != nil { // CR deleted: owner signal safe
			return ctrl.Result{}, err
		} else if ok {
			if err := r.LDB.Delete(ctx, acctDN); err != nil {
				return ctrl.Result{}, err
			}
		}
		controllerutil.RemoveFinalizer(fs, sambav1.FSMachineFinalizer)
		return ctrl.Result{}, client.IgnoreNotFound(r.Client.Update(ctx, fs))
	}
	// Add our finalizer before the join, so a later deletion always reaches the cleanup above. Stop after the
	// update (fresh resourceVersion), like the directory finalizer does.
	if controllerutil.AddFinalizer(fs, sambav1.FSMachineFinalizer) {
		return ctrl.Result{}, r.Client.Update(ctx, fs)
	}

	if meta.IsStatusConditionTrue(fs.Status.Conditions, "Joined") {
		// Joined: neutralize the account (idempotent). A half-finished join stays retryable by the joiner
		// (still the owner) because we only act once Joined.
		if err := r.neutralizeMachineAccount(ctx, fs); err != nil {
			return ctrl.Result{}, err
		}
	} else {
		// Not joined = bootstrap needed (a fresh file server, a lost state PVC, or a CR recreated under the
		// same name). A neutralized account left by a previous incarnation can be neither reused nor deleted
		// by the join account, so the join would fail forever; remove the recognized stale account so the
		// joiner recreates it fresh. Recognition requires three signals, never the marker alone (S-08 2b).
		if err := r.cleanupStaleForRejoin(ctx, fs); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{RequeueAfter: r.Resync}, nil
}

// cleanupStaleForRejoin deletes the machine account of a file server that needs to (re)join, but ONLY when
// the account is recognizably cnds's own for THIS file server: it sits in the machines OU (by the DN we
// build), its sAMAccountName is this file server's, and its provenance is confirmed by either the agent's
// marker (same namespace and name) or an owner still equal to the join account (not yet neutralized). The
// three signals together stop a file server named like a DC or a hand-made host from deleting that host's
// account (the S-05 flaw, displaced).
func (r *FSJoinReconciler) cleanupStaleForRejoin(ctx context.Context, fs *sambav1.SambaFileServer) error {
	// Marker only (allowOwner=false): a join in progress has owner = joiner but no marker yet, and must not
	// be deleted mid-join (R-05).
	acctDN, ok, err := r.recognizedOwnAccount(ctx, fs, false)
	if err != nil || !ok {
		return err // search error/transient (retried next resync) or provenance unconfirmed: leave it
	}
	return r.LDB.Delete(ctx, acctDN)
}

// recognizedOwnAccount returns the DN of this file server's machine account when it is recognizably
// cnds's own for THIS file server, and ok=false otherwise (absent, named for something else, or
// provenance unconfirmed). It is never recognized on one signal: it must sit in the machines OU (by the DN
// we build), carry this file server's sAMAccountName, AND have its provenance confirmed by the agent's
// marker (same namespace and name) — or, when allowOwner is set, an owner still equal to the join account
// (a created-but-not-yet-neutralized account). allowOwner is true ONLY on the CR-delete path: in the rejoin
// path it would match an account in the middle of a join (owner = joiner, not yet Joined) and delete it
// (R-05). This stops a file server named like a DC or a hand-made host from touching that host's account.
func (r *FSJoinReconciler) recognizedOwnAccount(ctx context.Context, fs *sambav1.SambaFileServer, allowOwner bool) (string, bool, error) {
	root, err := r.RootDN(ctx)
	if err != nil {
		return "", false, err
	}
	sam := strings.ToUpper(fs.Name) + "$"
	acctDN := "CN=" + directory.EscapeRDN(strings.ToUpper(fs.Name)) + ",OU=" + directory.EscapeRDN(machinesOUName) + "," + root
	es, err := r.LDB.Search(ctx, acctDN, "base", "", "sAMAccountName", "info")
	if err != nil || len(es) == 0 {
		return "", false, nil // absent, or search error (transient): treat as nothing to touch
	}
	if !strings.EqualFold(es[0].First("sAMAccountName"), sam) {
		return "", false, nil // name does not match this file server: not ours
	}
	markerOK := strings.HasPrefix(es[0].First("info"), fsMarkerScope(fs.Namespace, fs.Name))
	ownerOK := false
	if !markerOK && allowOwner {
		if joinerSID, _ := r.joinAccountSID(ctx); joinerSID != "" {
			if sddl, _, e := r.LDB.Runner.Run(ctx, "", "samba-tool", "dsacl", "get", "--objectdn="+acctDN, "-H", r.LDB.URL); e == nil {
				ownerOK = sddlOwner(sddl) == joinerSID
			}
		}
	}
	if !markerOK && !ownerOK {
		return "", false, nil // in the OU and named right, but provenance unconfirmed: never act on one signal
	}
	return acctDN, true, nil
}

// neutralizeMachineAccount re-owns the file server's computer account to Domain Admins, strips the join
// account's directly-assigned ACEs, and stamps the provenance marker. It is idempotent and must not write
// anything once the account is already neutralized (it is replayed every resync — an unconditional write
// would churn replication): each step reads first and acts only on a difference.
func (r *FSJoinReconciler) neutralizeMachineAccount(ctx context.Context, fs *sambav1.SambaFileServer) error {
	root, err := r.RootDN(ctx)
	if err != nil {
		return err
	}
	acctDN := "CN=" + directory.EscapeRDN(strings.ToUpper(fs.Name)) + ",OU=" + directory.EscapeRDN(machinesOUName) + "," + root
	joinerSID, err := r.joinAccountSID(ctx)
	if err != nil || joinerSID == "" {
		return err
	}
	daSID := joinerSID[:strings.LastIndex(joinerSID, "-")] + "-512"

	// Read the current security descriptor once (also tells us the account exists; if not, the join is still
	// settling and the next resync retries).
	sddl, _, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "dsacl", "get", "--objectdn="+acctDN, "-H", r.LDB.URL)
	if err != nil {
		return nil // account not present yet (join still settling) or transient; retried next resync
	}

	// 1. Strip the join account's directly-assigned ACEs (keep inherited and SELF ACEs intact). Only when some
	// remain, so a neutralized account is a no-op.
	if aces := directACEsFor(sddl, joinerSID); len(aces) > 0 {
		joined := strings.Join(aces, "") // concatenated with no separator, as the SDDL parser expects
		if _, se, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "dsacl", "delete", "--objectdn="+acctDN, "--sddl="+joined, "-H", r.LDB.URL); err != nil {
			return fmt.Errorf("dsacl delete joiner ACEs on %s: %w: %s", acctDN, err, firstLine(se))
		}
	}

	// 2. Re-own to Domain Admins only if not already, touching only the owner (sd_flags SECINFO_OWNER) so the
	// DACL is untouched.
	if o := sddlOwner(sddl); o != "DA" && o != daSID {
		ldif := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: nTSecurityDescriptor\nnTSecurityDescriptor: O:%s\n", acctDN, daSID)
		if _, se, err := r.LDB.Runner.Run(ctx, ldif, "ldbmodify", "-H", r.LDB.URL, "--controls=sd_flags:1:1"); err != nil {
			return fmt.Errorf("re-own %s to Domain Admins: %w: %s", acctDN, err, firstLine(se))
		}
	}

	// 3. Stamp the provenance marker only if not already set. The marker is one of three cleanup signals (OU
	// + name + marker), never the sole proof: the machine account may be able to rewrite its own info, so a
	// compromised file server could at worst erase its own marker, not forge another account's identity.
	marker := fsMarker(fs.Namespace, fs.Name, string(fs.UID))
	cur, err := r.LDB.Search(ctx, acctDN, "base", "", "info")
	if err != nil {
		return err
	}
	if len(cur) == 0 || cur[0].First("info") != marker {
		return r.LDB.Modify(ctx, directory.NewModify(acctDN,
			directory.Change{Op: "replace", Attr: "info", Values: []string{marker}}))
	}
	return nil
}

// sddlOwner extracts the owner component ("O:<x>") of the SDDL that `samba-tool dsacl get` returns. That
// output begins with a "descriptor for <dn>:" header line, and the SDDL follows on its own line starting
// with "O:" — so we scan for that line rather than expecting the whole output to start with "O:" (R-05).
func sddlOwner(dsaclGet string) string {
	sddl := ""
	for line := range strings.SplitSeq(dsaclGet, "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "O:") {
			sddl = line
			break
		}
	}
	if sddl == "" {
		return ""
	}
	rest := sddl[2:]
	for _, sep := range []string{"G:", "D:", "S:"} {
		if i := strings.Index(rest, sep); i >= 0 {
			rest = rest[:i]
		}
	}
	return strings.TrimSpace(rest)
}

// directACEsFor returns the DIRECT (non-inherited) ACEs of the dsacl-get output whose trustee is sid. An ACE
// is "(type;flags;rights;objGUID;inheritGUID;sid[;...])"; it is inherited when its flags field contains "ID".
func directACEsFor(dsaclGet, sid string) []string {
	var out []string
	s := dsaclGet
	for {
		open := strings.IndexByte(s, '(')
		if open < 0 {
			break
		}
		close := strings.IndexByte(s[open:], ')')
		if close < 0 {
			break
		}
		ace := s[open : open+close+1] // includes the parentheses
		s = s[open+close+1:]
		body := ace[1 : len(ace)-1]
		fields := strings.Split(body, ";")
		if len(fields) < 6 {
			continue
		}
		if strings.TrimSpace(fields[5]) != sid { // the trustee SID is field index 5 of an ACE
			continue // not the join account's ACE
		}
		if strings.Contains(fields[1], "ID") {
			continue // inherited: managed by the parent, not deletable here
		}
		out = append(out, ace)
	}
	return out
}

// joinAccountSID returns the objectSid of the join account.
func (r *FSJoinReconciler) joinAccountSID(ctx context.Context) (string, error) {
	es, err := r.LDB.Search(ctx, r.BaseDN, "sub", "(sAMAccountName="+directory.EscapeFilter(JoinAccountName)+")", "objectSid")
	if err != nil || len(es) == 0 {
		return "", err
	}
	return es[0].First("objectSid"), nil
}
