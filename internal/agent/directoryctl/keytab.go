package directoryctl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// keytabHashAnnotation records the SHA-256 of the keytab last written, so the Secret is only rewritten when
// its content actually changes — avoiding a delete+create (and the window where the Secret is absent for pods
// mounting it) on every resync.
const keytabHashAnnotation = "cnds.dev/keytab-hash"

// keytabFingerprintAnnotation records a cheap fingerprint of what determines the keytab content (the account's
// pwdLastSet — which moves on every password change — plus the exported principals). When it matches, the keys
// have not changed and the EXPENSIVE `samba-tool domain exportkeytab` can be skipped entirely, instead of being
// re-run on every resync just to hash its output.
const keytabFingerprintAnnotation = "cnds.dev/keytab-fingerprint"

// exportKeytab, when spec.keytab is set, exports the account's service-principal keys with
// `samba-tool domain exportkeytab` (which must run on the DC) and writes them to a Secret. It runs last in
// apply(), after the password (keys exist) and SPNs (the principals to export) are in place.
func (r *UserReconciler) exportKeytab(ctx context.Context, u *sambav1.SambaUser) error {
	if u.Spec.Keytab == nil {
		return nil
	}
	// The account principal is always exported, then any SPNs on top. The account key is needed by a
	// consumer that must *initiate* as the account (a federation gateway's client SASL/GSSAPI bind) and
	// to decrypt service tickets for the account's own SPNs (KDC anti-spoofing) — both key the account,
	// not the SPN. An SPN-only keytab (the former behaviour) cannot do either; extra entries never hurt
	// an acceptor that only needs an SPN key.
	principals := make([]string, 0, 1+len(u.Spec.ServicePrincipalNames))
	principals = append(principals, u.Spec.SAMAccountName+"@"+r.Zone)
	principals = append(principals, u.Spec.ServicePrincipalNames...)

	owner := metav1.OwnerReference{
		APIVersion: sambav1.GroupVersion.String(), Kind: "SambaUser", Name: u.Name, UID: u.UID,
	}
	// Skip the expensive export when the keys and principals are unchanged since the last one. Read pwdLastSet
	// FRESH here (not from the entry read at the top of the reconcile) because it runs after applyPassword:
	// a password set this cycle must be reflected, or we would keep a stale keytab. A single light ldbsearch
	// for one attribute is far cheaper than the Python `samba-tool domain exportkeytab` it lets us skip.
	var pwdLastSet string
	if u.Status.ObjectGUID != "" {
		if e, err := r.LDB.ByGUID(ctx, u.Status.ObjectGUID, "pwdLastSet"); err == nil {
			pwdLastSet = e.First("pwdLastSet")
		}
	}
	fp := keytabFingerprint(pwdLastSet, principals)
	if fp != "" {
		if sec, err := getSecret(ctx, r.Namespace, u.Spec.Keytab.SecretName); err == nil && sec != nil &&
			secretOwnedBy(sec, owner) && len(sec.Data["krb5.keytab"]) > 0 &&
			sec.Annotations[keytabFingerprintAnnotation] == fp {
			return nil // unchanged: the exported keytab is still current
		}
	}

	path := filepath.Join(os.TempDir(), "cnds-keytab-"+u.Spec.SAMAccountName)
	_ = os.Remove(path)
	defer func() { _ = os.Remove(path) }()
	for _, p := range principals {
		// exportkeytab appends to an existing keytab, so looping over principals accumulates them.
		if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "domain", "exportkeytab", path, "--principal="+p); err != nil {
			return fmt.Errorf("exportkeytab %s: %w: %s", p, err, firstLine(stderr))
		}
	}
	kt, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read keytab: %w", err)
	}
	return writeKeytabSecret(ctx, r.Namespace, u.Spec.Keytab.SecretName, kt, fp, owner)
}

// keytabFingerprint hashes what fully determines a keytab: the account's pwdLastSet (its keys change only when
// the password is (re)set) and the sorted set of exported principals. Empty pwdLastSet returns "" so the caller
// never skips the export when it cannot reliably tell whether the keys changed.
func keytabFingerprint(pwdLastSet string, principals []string) string {
	if pwdLastSet == "" {
		return ""
	}
	ps := append([]string(nil), principals...)
	slices.Sort(ps)
	return sha256hex([]byte(pwdLastSet + "\x00" + strings.Join(ps, "\x00")))
}

// getSecret returns the named Secret, or (nil, nil) when it does not exist.
func getSecret(ctx context.Context, namespace, name string) (*corev1.Secret, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	s, err := cs.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	return s, err
}

// writeKeytabSecret stores the keytab in a Secret (key "krb5.keytab"). The target name comes from the CR, so
// before writing it verifies the Secret is EITHER absent OR already owned by this resource (managed-by label
// + an ownerReference to it). It never overwrites a Secret it does not own — otherwise anyone able to create a
// SambaUser could point keytab.secretName at the admin/TLS/token Secret of the namespace and have the agent
// destroy it (S-03). It writes by delete+create (never patch/update, whose response would expose the content), and only when the content changed (keytabHashAnnotation), so an unchanged resync is a no-op.
func writeKeytabSecret(ctx context.Context, namespace, name string, keytab []byte, fingerprint string, owner metav1.OwnerReference) error {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	sum := sha256hex(keytab)

	existing, gerr := cs.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
	switch {
	case gerr == nil:
		if !secretOwnedBy(existing, owner) {
			return fmt.Errorf("keytab target Secret %q exists and is not managed by this resource "+
				"(missing managed-by label or ownerReference); refusing to overwrite", name)
		}
		if existing.Annotations[keytabHashAnnotation] == sum {
			return nil // ours and unchanged: nothing to do
		}
	case apierrors.IsNotFound(gerr):
		// absent: safe to create
	default:
		return gerr
	}

	sec := &corev1.Secret{
		Name: name, Namespace: namespace,
		Labels:          map[string]string{"app.kubernetes.io/name": "samba-keytab", "app.kubernetes.io/managed-by": "cnds"},
		Annotations:     map[string]string{keytabHashAnnotation: sum, keytabFingerprintAnnotation: fingerprint},
		OwnerReferences: []metav1.OwnerReference{owner},
		Data:            map[string][]byte{"krb5.keytab": keytab},
	}
	create := func() error {
		_, e := cs.CoreV1().Secrets(namespace).Create(ctx, sec, metav1.CreateOptions{})
		return e
	}
	// Only reached when the Secret is absent or verified ours-and-changed, so the delete never destroys a
	// foreign Secret.
	_ = cs.CoreV1().Secrets(namespace).Delete(ctx, name, metav1.DeleteOptions{})
	if err := create(); apierrors.IsAlreadyExists(err) {
		_ = cs.CoreV1().Secrets(namespace).Delete(ctx, name, metav1.DeleteOptions{})
		return create()
	} else {
		return err
	}
}

// secretOwnedBy reports whether the Secret carries cnds's management label and an ownerReference to the
// given owner (matched by UID, the forge-resistant identity).
func secretOwnedBy(s *corev1.Secret, owner metav1.OwnerReference) bool {
	if s.Labels["app.kubernetes.io/managed-by"] != "cnds" {
		return false
	}
	for _, o := range s.OwnerReferences {
		if o.UID == owner.UID && o.Kind == owner.Kind && o.Name == owner.Name {
			return true
		}
	}
	return false
}

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
