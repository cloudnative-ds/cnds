// Package directoryctl runs, inside the agent of a Managed DC, the reconcilers of directory resources
// (SambaOrganizationalUnit, SambaGroup, SambaUser, SambaDNSRecord). It writes locally through
// internal/directory; the operator never takes part in directory writes (decisions 0013, 0014).
package directoryctl

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/recorder"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// Env is what every reconciler of a DC shares.
type Env struct {
	Client      client.Client          // cached, namespaced
	Reader      client.Reader          // uncached: Secrets are read with get only, never listed
	Recorder    recorder.EventRecorder // surfaces admin-facing notices (e.g. unmanaged NTAuth entries — S-10)
	Namespace   string
	Domain      string // name of the SambaDomain served by this DC
	BaseDN      string // DC=corp,DC=example,DC=org
	Zone        string
	HostName    string // this DC in the AD zone, e.g. dc-0
	LDB         *directory.LDB
	DNS         *directory.DNS
	TrustDNS    TrustDNS // wires a trust's bind9 forward zone + hot-reload; nil when the DC is not bind9 (#2)
	Resync      time.Duration
	HMACKey     []byte
	Syncs       *atomic.Int64  // reconcile loops, reported by the agent status
	Join        *JoinReport    // join-infra readiness reported up to the agent status (S-08)
	NTAuth      *NTAuthReport  // unmanaged NTAuth entries reported up to the agent status (S-10/point-3)
	GPOScan     *GPOScanReport // GPOs owned by no SambaGroupPolicy, reported up to the agent status (gpo-ou-findings #3)
	AdminExpiry *atomic.Int64  // Administrator password expiry (AD filetime; 0 = never/unknown), reported up (R-06 sibling)

	writerMu sync.Mutex // guards the cached directory-writer verdict below
	writerOK bool
	writerAt time.Time
}

// notWriterResult requeues a directory reconcile that this DC must not perform because it is not the
// current directory writer (not the PDC holder) — see isDirectoryWriter (S-04).
var notWriterResult = ctrl.Result{RequeueAfter: 30 * time.Second}

// isDirectoryWriter reports whether THIS DC currently holds the PDC-emulator FSMO role — the single writer of
// directory objects (S-04). The directory reconcilers (OU/User/Group/DNSRecord/GroupPolicy/TrustedCA/GMSA)
// run on every Managed DC but must write on only one, or two agents race (duplicate objects, unicodePwd
// ping-pong from the per-DC HMAC fingerprint key). On a single-DC domain the sole DC holds every role, so it
// always writes; on a multi-DC domain only the PDC holder does, and the FSMO reconciler (always-on, ungated)
// converges the PDC role to the planned DC. The verdict is cached briefly so a reconcile storm does not run
// `fsmo show` each time; a transient error keeps the last verdict (never flips a non-writer to writer).
func (e *Env) isDirectoryWriter(ctx context.Context) bool {
	e.writerMu.Lock()
	defer e.writerMu.Unlock()
	if !e.writerAt.IsZero() && time.Since(e.writerAt) < 15*time.Second {
		return e.writerOK
	}
	owned, err := e.ownedRoles(ctx)
	if err != nil {
		return e.writerOK
	}
	e.writerOK, e.writerAt = owned["pdc"], time.Now()
	return e.writerOK
}

// RootDN is the DN of the root OU of managed objects.
func (e *Env) RootDN(ctx context.Context) (string, error) {
	d := &sambav1.SambaDomain{}
	if err := e.Client.Get(ctx, types.NamespacedName{Namespace: e.Namespace, Name: e.Domain}, d); err != nil {
		return "", err
	}
	root := d.Spec.Directory.RootOU
	if root == "" {
		root = "cnds"
	}
	return "OU=" + directory.EscapeRDN(root) + "," + e.BaseDN, nil
}

// EnsureRootOU creates the root OU when it is missing. It is the only object created outside a resource.
func (e *Env) EnsureRootOU(ctx context.Context) (string, error) {
	dn, err := e.RootDN(ctx)
	if err != nil {
		return "", err
	}
	if ok, err := e.exists(ctx, dn); err != nil || ok {
		return dn, err
	}
	name := strings.TrimPrefix(strings.SplitN(dn, ",", 2)[0], "OU=")
	return dn, e.LDB.Modify(ctx, directory.NewAdd(dn, map[string][]string{
		"objectClass": {"organizationalUnit"}, "ou": {unescape(name)},
		"description": {"Objects managed by CNDS"},
	}))
}

func (e *Env) exists(ctx context.Context, dn string) (bool, error) {
	es, err := e.LDB.Search(ctx, dn, "base", "", "objectGUID")
	return len(es) > 0, err
}

func unescape(v string) string { return strings.ReplaceAll(v, `\`, "") }

// mine tells whether a resource targets the domain of this DC.
func (e *Env) mine(ref sambav1.LocalRef) bool { return ref.Name == e.Domain }

// ouDN resolves the DN under which an object lives: a ready SambaOrganizationalUnit, or the root OU.
func (e *Env) ouDN(ctx context.Context, ref *sambav1.LocalRef) (string, error) {
	if ref == nil {
		return e.EnsureRootOU(ctx)
	}
	ou := &sambav1.SambaOrganizationalUnit{}
	if err := e.Client.Get(ctx, types.NamespacedName{Namespace: e.Namespace, Name: ref.Name}, ou); err != nil {
		return "", notReady(fmt.Sprintf("organizational unit %s: %v", ref.Name, err))
	}
	if ou.Status.DN == "" || !meta.IsStatusConditionTrue(ou.Status.Conditions, "Ready") {
		return "", notReady(fmt.Sprintf("organizational unit %s is not ready", ref.Name))
	}
	return ou.Status.DN, nil
}

// refNotReady marks a dependency that is not ready yet: the resource waits, it is not an error.
type refNotReady string

func (r refNotReady) Error() string { return string(r) }
func notReady(msg string) error     { return refNotReady(msg) }

func parentOf(dn string) string {
	parts := splitDN(dn)
	if len(parts) < 2 {
		return ""
	}
	return strings.Join(parts[1:], ",")
}

// splitDN splits on unescaped commas.
func splitDN(dn string) []string {
	var parts []string
	var cur strings.Builder
	esc := false
	for _, r := range dn {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\':
			cur.WriteRune(r)
			esc = true
		case r == ',':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(parts, cur.String())
}

func rdnOf(dn string) string { return splitDN(dn)[0] }

// result turns the outcome of a reconcile into a Ready condition and a requeue.
func (e *Env) result(conds *[]metav1.Condition, gen int64, err error) ctrl.Result {
	c := metav1.Condition{Type: "Ready", ObservedGeneration: gen}
	switch err.(type) {
	case nil:
		c.Status, c.Reason, c.Message = metav1.ConditionTrue, sambav1.ReasonApplied, "applied"
	case refNotReady:
		c.Status, c.Reason, c.Message = metav1.ConditionFalse, sambav1.ReasonReferenceNotReady, err.Error()
	case conflict:
		c.Status, c.Reason, c.Message = metav1.ConditionFalse, sambav1.ReasonAlreadyExists, err.Error()
	case secretMissing:
		c.Status, c.Reason, c.Message = metav1.ConditionFalse, sambav1.ReasonSecretNotFound, err.Error()
	default:
		c.Status, c.Reason, c.Message = metav1.ConditionFalse, sambav1.ReasonDirectoryError, err.Error()
	}
	meta.SetStatusCondition(conds, c)
	if err != nil {
		return ctrl.Result{RequeueAfter: 10 * time.Second}
	}
	return ctrl.Result{RequeueAfter: e.Resync}
}

type conflict string

func (c conflict) Error() string { return string(c) }

type secretMissing string

func (s secretMissing) Error() string { return string(s) }

// finalize handles the deletion of a resource: removes the AD object (deletionPolicy Delete) then the finalizer.
// It returns true when the resource is being deleted.
func (e *Env) finalize(ctx context.Context, obj client.Object, policy sambav1.DeletionPolicy, remove func() error) (bool, error) {
	if obj.GetDeletionTimestamp().IsZero() {
		if controllerutil.AddFinalizer(obj, sambav1.DirectoryFinalizer) {
			// Stop after adding the finalizer: the update re-triggers reconcile with a fresh
			// resourceVersion, so the later status update does not conflict.
			return true, e.Client.Update(ctx, obj)
		}
		return false, nil
	}
	if !controllerutil.ContainsFinalizer(obj, sambav1.DirectoryFinalizer) {
		return true, nil
	}
	if policy != sambav1.DeletionOrphan {
		if err := remove(); err != nil {
			return true, err
		}
	}
	controllerutil.RemoveFinalizer(obj, sambav1.DirectoryFinalizer)
	return true, client.IgnoreNotFound(e.Client.Update(ctx, obj))
}

func ignoreGone(err error) error {
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}
