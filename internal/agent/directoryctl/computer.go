package directoryctl

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// odjBlobHashAnnotation records the SHA-256 of the ODJ blob last written, so the Secret is written only once
// (the blob is one-shot: it carries the machine account password). computerClassGUID (the AD schemaIDGUID of
// the "computer" class, used in the create-child delegation ACE) is declared in joininfra.go.
const odjBlobHashAnnotation = "cnds.dev/odj-blob-hash"

// ComputerReconciler provisions a domain computer account and emits an Offline Domain Join (ODJ) blob into a
// Secret, so a machine can join the domain offline (VM first boot, golden image, air-gap) without an
// interactive credential and without NTLM.
type ComputerReconciler struct{ *Env }

func (r *ComputerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	c := &sambav1.SambaComputer{}
	if err := r.Client.Get(ctx, req.NamespacedName, c); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(c.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if gone, err := r.finalize(ctx, c, c.Spec.DeletionPolicy, func() error { return r.removeByGUID(ctx, c.Status.ObjectGUID) }); gone || err != nil {
		return ctrl.Result{}, err
	}
	before := c.Status.DeepCopy()
	err := r.applyComputer(ctx, c)
	res := r.result(&c.Status.Conditions, c.Generation, err)
	c.Status.ObservedGeneration = c.Generation
	if !equality.Semantic.DeepEqual(before, &c.Status) {
		if uerr := r.Client.Status().Update(ctx, c); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

func (r *ComputerReconciler) applyComputer(ctx context.Context, c *sambav1.SambaComputer) error {
	parent, err := r.ouDN(ctx, c.Spec.OURef)
	if err != nil {
		return err
	}
	name := strings.ToUpper(c.Spec.Name) // NetBIOS computer name
	c.Status.NetbiosName = name + "$"

	// One-shot: the ODJ blob carries the machine account password, and once a machine consumes it the machine
	// owns the account and rotates its own password. Re-provisioning would reset that password and break an
	// already-joined machine — so once provisioned (ObjectGUID set), never touch it again. To get a fresh blob,
	// delete and recreate this resource.
	if c.Status.ObjectGUID != "" {
		c.Status.BlobSecretRef = c.Spec.ODJBlobSecretName
		return nil
	}

	// Delegate create-computer on the target OU to Enterprise Domain Controllers (SDDL alias ED): every DC's
	// token carries S-1-5-9, so `net offlinejoin provision -P` — authenticating as the local DC machine account
	// over Kerberos — may create the computer object there. No admin credential, no per-DC SID lookup, no NTLM.
	// Idempotent.
	if err := r.ensureComputerDelegation(ctx, parent); err != nil {
		return err
	}

	blob, err := r.provisionODJ(ctx, name, parent)
	if err != nil {
		return err
	}

	dn := "CN=" + directory.EscapeRDN(name) + "," + parent
	if err := r.recordGUID(ctx, &c.Status.DirectoryStatus, dn); err != nil {
		return err
	}

	owner := metav1.OwnerReference{
		APIVersion: sambav1.GroupVersion.String(), Kind: "SambaComputer", Name: c.Name, UID: c.UID,
	}
	if err := writeBlobSecret(ctx, r.Namespace, c.Spec.ODJBlobSecretName, blob, owner); err != nil {
		return err
	}
	c.Status.BlobSecretRef = c.Spec.ODJBlobSecretName
	return nil
}

// ensureComputerDelegation adds, once, an ACE granting create-computer on the OU to Enterprise Domain
// Controllers, so the DC's own machine account (-P, Kerberos) may create the computer object there.
func (r *ComputerReconciler) ensureComputerDelegation(ctx context.Context, ouDN string) error {
	ace := "(OA;CI;CC;" + computerClassGUID + ";;ED)"
	out, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "dsacl", "get", "--objectdn="+ouDN)
	if err != nil {
		return fmt.Errorf("dsacl get %s: %w: %s", ouDN, err, firstLine(stderr))
	}
	if strings.Contains(out, ace) {
		return nil
	}
	if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "dsacl", "set", "--objectdn="+ouDN, "--sddl="+ace); err != nil {
		return fmt.Errorf("dsacl set %s: %w: %s", ouDN, err, firstLine(stderr))
	}
	return nil
}

// provisionODJ creates the computer account in the OU and returns its Offline Domain Join blob. It
// authenticates as the local DC machine account over Kerberos (-P --use-kerberos=required): no NTLM, no admin
// credential. `net offlinejoin provision` sets the machine password and serialises it into the blob.
func (r *ComputerReconciler) provisionODJ(ctx context.Context, name, ouDN string) ([]byte, error) {
	path := filepath.Join(os.TempDir(), "cnds-odj-"+name)
	_ = os.Remove(path)
	defer func() { _ = os.Remove(path) }()
	if _, stderr, err := r.LDB.Runner.Run(ctx, "", "net", "offlinejoin", "provision",
		"domain="+strings.ToUpper(r.Zone), "machine_name="+name, "machine_account_ou="+ouDN,
		"savefile="+path, "-P", "--use-kerberos=required"); err != nil {
		return nil, fmt.Errorf("offlinejoin provision %s: %w: %s", name, err, firstLine(stderr))
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read odj blob: %w", err)
	}
	if len(blob) == 0 {
		return nil, fmt.Errorf("offlinejoin provision %s: empty blob", name)
	}
	return blob, nil
}

// writeBlobSecret stores the ODJ blob in a Secret (key "odj.blob"), mirroring writeKeytabSecret: it only
// overwrites a Secret that is absent or already owned by this resource (managed-by label + ownerReference),
// writes by delete+create (never patch/update, whose response would echo the content), and
// skips when the content is unchanged.
func writeBlobSecret(ctx context.Context, namespace, name string, blob []byte, owner metav1.OwnerReference) error {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	sum := sha256hex(blob)

	existing, gerr := cs.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
	switch {
	case gerr == nil:
		if !secretOwnedBy(existing, owner) {
			return fmt.Errorf("ODJ blob target Secret %q exists and is not managed by this resource "+
				"(missing managed-by label or ownerReference); refusing to overwrite", name)
		}
		if existing.Annotations[odjBlobHashAnnotation] == sum {
			return nil
		}
	case apierrors.IsNotFound(gerr):
	default:
		return gerr
	}

	sec := &corev1.Secret{
		Name: name, Namespace: namespace,
		Labels:          map[string]string{"app.kubernetes.io/name": "samba-odj", "app.kubernetes.io/managed-by": "cnds"},
		Annotations:     map[string]string{odjBlobHashAnnotation: sum},
		OwnerReferences: []metav1.OwnerReference{owner},
		Data:            map[string][]byte{"odj.blob": blob},
	}
	create := func() error {
		_, e := cs.CoreV1().Secrets(namespace).Create(ctx, sec, metav1.CreateOptions{})
		return e
	}
	_ = cs.CoreV1().Secrets(namespace).Delete(ctx, name, metav1.DeleteOptions{})
	if err := create(); apierrors.IsAlreadyExists(err) {
		_ = cs.CoreV1().Secrets(namespace).Delete(ctx, name, metav1.DeleteOptions{})
		return create()
	} else {
		return err
	}
}
