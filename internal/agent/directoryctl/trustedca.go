package directoryctl

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// thumbprint is the SHA-256 fingerprint (lower-case hex) of a certificate's DER — its stable identity
// across SambaTrustedCA resources (serials are not unique between CAs).
func thumbprint(der string) string {
	sum := sha256.Sum256([]byte(der))
	return hex.EncodeToString(sum[:])
}

// CAReconciler publishes SambaTrustedCA resources into the directory's PKI trust stores. It never runs a
// privileged CA tool: it writes the certificationAuthority objects by hand on sam.ldb, exactly as the GPO
// reconciler builds GPOs. The CA itself stays external.
type CAReconciler struct{ *Env }

// crlPlaceholder satisfies the mandatory authorityRevocationList / certificateRevocationList attributes of the
// certificationAuthority class when no CRL is supplied. These attributes are not read for NTAuth trust.
var crlPlaceholder = string([]byte{0})

type caCert struct {
	der    string // raw DER bytes
	serial string // upper-case hex
	cn     string
	thumb  string // SHA-256 of der, lower-case hex
}

func (r *CAReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	p := &sambav1.SambaTrustedCA{}
	if err := r.Client.Get(ctx, req.NamespacedName, p); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(p.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if gone, err := r.finalizeCA(ctx, p); gone || err != nil {
		return ctrl.Result{}, err
	}
	before := p.Status.DeepCopy()
	err := r.applyCA(ctx, p)
	res := r.result(&p.Status.Conditions, p.Generation, err)
	p.Status.ObservedGeneration = p.Generation
	if !equality.Semantic.DeepEqual(before, &p.Status) {
		if uerr := r.Client.Status().Update(ctx, p); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

func (r *CAReconciler) pks() string {
	return "CN=Public Key Services,CN=Services,CN=Configuration," + r.BaseDN
}

func (r *CAReconciler) ntAuthDN() string { return "CN=NTAuthCertificates," + r.pks() }

func (r *CAReconciler) loadCerts(ctx context.Context, p *sambav1.SambaTrustedCA) ([]caCert, error) {
	s := &corev1.Secret{}
	key := types.NamespacedName{Namespace: r.Namespace, Name: p.Spec.CASecretRef.Name}
	if err := r.Reader.Get(ctx, key, s); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, secretMissing(fmt.Sprintf("secret %s not found", key.Name))
		}
		return nil, err
	}
	k := p.Spec.Key
	if k == "" {
		k = "ca.crt"
	}
	pemData, ok := s.Data[k]
	if !ok {
		return nil, secretMissing(fmt.Sprintf("key %s missing in secret %s", k, key.Name))
	}
	var out []caCert
	rest := pemData
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate in secret %s: %w", key.Name, err)
		}
		// NTAuth and the root store are CA trust stores; publishing a leaf there would trust an end-entity
		// certificate as an issuer of logon certs. Require basicConstraints CA:TRUE (S-10).
		if !c.IsCA {
			return nil, fmt.Errorf("certificate %q in secret %s is not a CA (basicConstraints CA:TRUE required)", c.Subject.CommonName, key.Name)
		}
		der := string(block.Bytes)
		out = append(out, caCert{
			der:    der,
			serial: strings.ToUpper(c.SerialNumber.Text(16)),
			cn:     c.Subject.CommonName,
			thumb:  thumbprint(der),
		})
	}
	if len(out) == 0 {
		return nil, secretMissing(fmt.Sprintf("no certificate in secret %s key %s", key.Name, k))
	}
	return out, nil
}

func (r *CAReconciler) applyCA(ctx context.Context, p *sambav1.SambaTrustedCA) error {
	certs, err := r.loadCerts(ctx, p)
	if err != nil {
		return err
	}
	var serials, thumbs, rootDNs []string
	for _, c := range certs {
		serials = append(serials, c.serial)
		thumbs = append(thumbs, c.thumb)
	}

	if ptrBool(p.Spec.NTAuth) {
		p.Status.NTAuthDN = r.ntAuthDN()
	} else {
		p.Status.NTAuthDN = ""
	}
	// Record what THIS resource publishes BEFORE the domain-wide NTAuth reconcile: reconcileNTAuth reads
	// every resource's status to know what is "ours", and this status is persisted only after applyCA
	// returns — so it is set here first (reconcileNTAuth also re-reads this resource's Secret directly).
	p.Status.PublishedSerials = serials
	p.Status.PublishedThumbprints = thumbs

	if ptrBool(p.Spec.RootStore) {
		for _, c := range certs {
			dn, err := r.publishRoot(ctx, c)
			if err != nil {
				return err
			}
			rootDNs = append(rootDNs, dn)
		}
	}
	p.Status.RootStoreDNs = rootDNs

	// Bring NTAuth to the union of managed certs (add/remove). Orphan ENTRIES are surfaced domain-wide by the
	// NTAuthScanReconciler on the SambaDomain (Q-09/point-3), not per SambaTrustedCA — a single place, and one
	// that is visible even when there is no SambaTrustedCA at all.
	if err := r.reconcileNTAuth(ctx); err != nil {
		return err
	}
	return nil
}

// reconcileNTAuth brings CN=NTAuthCertificates to the union of the domain's SambaTrustedCA certificates
// (S-10). It is reference-counted by thumbprint across ALL resources, so a certificate published by two
// resources stays while either keeps it. It:
//   - ADDS certificates a resource declares but NTAuth lacks;
//   - REMOVES certificates we published (recorded in some resource's status) that no resource claims any
//     more — the fix for "a CA removed from a Secret stayed trusted";
//   - LEAVES, and only surfaces as an Event, entries no resource owns: an admin may have added them by
//     hand (especially in Detached), so the operator never deletes them on its own.
//
// A resource with a deletion timestamp keeps nothing trusted (its certificates drop from "desired"); a
// resource whose Secret is transiently unreadable keeps what it last published, so a momentary read failure
// never drops a CA from trust. Returns the thumbprints of unmanaged (orphan) entries, for the caller to report.
func (r *CAReconciler) reconcileNTAuth(ctx context.Context) error {
	list := &sambav1.SambaTrustedCAList{}
	if err := r.Client.List(ctx, list, client.InNamespace(r.Namespace)); err != nil {
		return err
	}
	ours := map[string]bool{}      // thumb -> published by some resource (ever), from status
	protect := map[string]bool{}   // thumb -> must stay trusted now
	addable := map[string]string{} // thumb -> der, for entries we hold the bytes of and want present
	for i := range list.Items {
		q := &list.Items[i]
		if !r.mine(q.Spec.DomainRef) {
			continue
		}
		// Everything a managed resource has EVER published to NTAuth is "ours" — eligible for removal once no
		// resource protects it any more. Recorded even when NTAuth is now disabled (ntAuth:true->false) or the
		// resource is being deleted, so DE-MANAGING a CA REMOVES its certificate from NTAuth instead of leaving
		// it as an orphan. This is what a logon-CA cutover needs: flipping the old signing CA to ntAuth:false
		// (keeping it in the root store) must drop it from the KDC anchors, or an attacker's cert from that CA
		// would still authenticate. Entries no managed resource ever claimed are still left + surfaced (below).
		for _, t := range q.Status.PublishedThumbprints {
			ours[t] = true
		}
		if !ptrBool(q.Spec.NTAuth) || q.DeletionTimestamp != nil {
			continue // NTAuth disabled for this resource, or being deleted: keeps nothing trusted
		}
		certs, err := r.loadCerts(ctx, q)
		if err != nil {
			if _, ok := err.(secretMissing); ok {
				for _, t := range q.Status.PublishedThumbprints {
					protect[t] = true // transient read failure: keep trusting what it last published
				}
				continue
			}
			return err
		}
		for _, c := range certs {
			protect[c.thumb] = true
			addable[c.thumb] = c.der
			ours[c.thumb] = true
		}
	}

	dn := r.ntAuthDN()
	cur, err := r.currentCACerts(ctx, dn)
	if err != nil {
		return err
	}

	if cur == nil { // object missing: create it with all declared certs (if any)
		if len(addable) == 0 {
			return nil
		}
		ders := make([]string, 0, len(addable))
		for _, der := range addable {
			ders = append(ders, der)
		}
		slices.Sort(ders)
		return r.LDB.Add(ctx, directory.NewAdd(dn, map[string][]string{
			"objectClass":               {"certificationAuthority"},
			"cn":                        {"NTAuthCertificates"},
			"cACertificate":             ders,
			"authorityRevocationList":   {crlPlaceholder},
			"certificateRevocationList": {crlPlaceholder},
		}))
	}

	curThumbs := map[string]bool{}
	for _, der := range cur {
		curThumbs[thumbprint(der)] = true
	}
	var toAdd, toRemove []string
	for t, der := range addable {
		if !curThumbs[t] {
			toAdd = append(toAdd, der)
		}
	}
	for _, der := range cur {
		t := thumbprint(der)
		if protect[t] {
			continue
		}
		if ours[t] {
			toRemove = append(toRemove, der)
		}
	}
	slices.Sort(toAdd)
	slices.Sort(toRemove)

	// cACertificate is mandatory on the object: if the reconcile would empty it, delete the object instead.
	if len(cur)+len(toAdd)-len(toRemove) == 0 {
		return r.LDB.Delete(ctx, dn)
	}
	var changes []directory.Change
	if len(toAdd) > 0 {
		changes = append(changes, directory.Change{Op: "add", Attr: "cACertificate", Values: toAdd})
	}
	if len(toRemove) > 0 {
		changes = append(changes, directory.Change{Op: "delete", Attr: "cACertificate", Values: toRemove})
	}
	if len(changes) == 0 {
		return nil
	}
	return r.LDB.Modify(ctx, directory.NewModify(dn, changes...))
}

// NTAuthReport carries the thumbprints of unmanaged (orphan) NTAuth entries from the directory layer up to
// the agent status (S-10 / point-3), so the operator can surface them as ONE condition on the SambaDomain —
// visible even when there is no SambaTrustedCA at all, instead of being repeated on every CR. Concurrency-safe.
type NTAuthReport struct {
	mu      sync.Mutex
	orphans []string
}

func (r *NTAuthReport) set(orphans []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.orphans = append([]string(nil), orphans...)
}

// Get returns the last-reported orphan thumbprints (a copy).
func (r *NTAuthReport) Get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.orphans...)
}

// scanNTAuthOrphans reads NTAuth and returns the thumbprints of entries owned by no SambaTrustedCA (trusted
// but unmanaged — added by hand or left from Detached). READ-ONLY: it never modifies NTAuth (that is
// reconcileNTAuth's job), so it cannot race the writer, and with zero SambaTrustedCA it reports every entry.
func (r *CAReconciler) scanNTAuthOrphans(ctx context.Context) ([]string, error) {
	list := &sambav1.SambaTrustedCAList{}
	if err := r.Client.List(ctx, list, client.InNamespace(r.Namespace)); err != nil {
		return nil, err
	}
	managed := map[string]bool{} // thumbprint owned (now or last-published) by a live SambaTrustedCA of ours
	for i := range list.Items {
		q := &list.Items[i]
		if !r.mine(q.Spec.DomainRef) || !ptrBool(q.Spec.NTAuth) {
			continue
		}
		for _, t := range q.Status.PublishedThumbprints {
			managed[t] = true // includes a transiently-unreadable Secret: what it last published stays "managed"
		}
		if q.DeletionTimestamp != nil {
			continue
		}
		certs, err := r.loadCerts(ctx, q)
		if err != nil {
			if _, ok := err.(secretMissing); ok {
				continue
			}
			return nil, err
		}
		for _, c := range certs {
			managed[c.thumb] = true
		}
	}
	cur, err := r.currentCACerts(ctx, r.ntAuthDN())
	if err != nil {
		return nil, err
	}
	var orphans []string
	for _, der := range cur {
		if t := thumbprint(der); !managed[t] {
			orphans = append(orphans, t)
		}
	}
	slices.Sort(orphans)
	return orphans, nil
}

// NTAuthScanReconciler surfaces unmanaged NTAuth entries domain-wide. It reconciles the SambaDomain (so it
// runs even with no SambaTrustedCA) on the PDC holder (the single NTAuth authority), scans read-only, and
// reports the orphans up to the agent status; the operator turns that into one SambaDomain condition.
type NTAuthScanReconciler struct{ *CAReconciler }

func (r *NTAuthScanReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	d := &sambav1.SambaDomain{}
	if err := r.Client.Get(ctx, req.NamespacedName, d); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if d.Name != r.Domain || !r.isDirectoryWriter(ctx) {
		return ctrl.Result{}, nil // one authoritative source: the PDC holder
	}
	orphans, err := r.scanNTAuthOrphans(ctx)
	if err != nil {
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil // transient read: retry, keep the last report
	}
	r.NTAuth.set(orphans)
	return ctrl.Result{RequeueAfter: r.Resync}, nil
}

func (r *CAReconciler) publishRoot(ctx context.Context, c caCert) (string, error) {
	dn := r.rootDN(c)
	ok, err := r.exists(ctx, dn)
	if err != nil {
		return "", err
	}
	if ok {
		return dn, nil
	}
	err = r.LDB.Add(ctx, directory.NewAdd(dn, map[string][]string{
		"objectClass":               {"certificationAuthority"},
		"cn":                        {rdnValue(dn)},
		"cACertificate":             {c.der},
		"authorityRevocationList":   {crlPlaceholder},
		"certificateRevocationList": {crlPlaceholder},
	}))
	return dn, err
}

func (r *CAReconciler) rootDN(c caCert) string {
	name := c.cn
	if name == "" {
		name = "ca"
	}
	short := c.serial
	if len(short) > 8 {
		short = short[:8]
	}
	return "CN=" + directory.EscapeRDN(name+"-"+short) + ",CN=Certification Authorities," + r.pks()
}

func (r *CAReconciler) currentCACerts(ctx context.Context, dn string) ([]string, error) {
	es, err := r.LDB.Search(ctx, dn, "base", "", "cACertificate")
	if err != nil {
		return nil, err
	}
	if len(es) == 0 {
		return nil, nil
	}
	return es[0].Attrs["cacertificate"], nil
}

func (r *CAReconciler) finalizeCA(ctx context.Context, p *sambav1.SambaTrustedCA) (bool, error) {
	return r.finalize(ctx, p, p.Spec.DeletionPolicy, func() error {
		// Root-store objects are solely ours: delete them by their recorded DNs.
		for _, dn := range p.Status.RootStoreDNs {
			if err := r.LDB.Delete(ctx, dn); err != nil {
				return err
			}
		}
		// NTAuth is shared and reference-counted: the domain-wide reconcile removes this resource's
		// certificates ONLY if no other resource still claims them. It works from status (not the Secret),
		// so a deleted or already-gone Secret is handled; this resource carries a deletion timestamp now,
		// so it no longer keeps anything trusted.
		return r.reconcileNTAuth(ctx)
	})
}

func ptrBool(p *bool) bool {
	if p == nil {
		return true
	}
	return *p
}

func rdnValue(dn string) string {
	rdn := splitDN(dn)[0]
	if _, after, ok := strings.Cut(rdn, "="); ok {
		return unescape(after)
	}
	return rdn
}
