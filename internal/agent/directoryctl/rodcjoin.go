package directoryctl

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// Why this exists: Samba's RODC join is monolithic (precreate + replicate in one run) and needs a privileged
// account (~Domain Admins) AT join time — there is no staged/delegated RODC join in Samba. An RODC must not
// hold a domain-wide secret at rest, so the PDC agent materializes the domain Administrator credential into a
// per-RODC Secret ONLY while the join is pending (requested via sambav1.RODCJoinAnnotationPrefix on the
// SambaDomain by the SambaDomainRO controller). Once the RODC reports joined, the controller removes the
// annotation AND deletes the Secret (the operator may delete a Secret it must never read).
// The agent only ever creates it.

// ensureRODCJoinSecrets materializes the Administrator credential into a per-RODC join Secret for each pending
// RODC-join request annotated on the SambaDomain. Create-only (the controller owns deletion): reads the admin
// Secret by name (never lists) and never resets the Administrator password.
func (e *Env) ensureRODCJoinSecrets(ctx context.Context, d *sambav1.SambaDomain) error {
	var pending []string
	for k := range d.Annotations {
		if ro := strings.TrimPrefix(k, sambav1.RODCJoinAnnotationPrefix); ro != k && ro != "" {
			pending = append(pending, ro)
		}
	}
	if len(pending) == 0 {
		return nil
	}
	// Admin credential source (same convention as resources.AdminSecretName/Key, inlined to avoid an import cycle).
	adminName, adminKey := d.Name+"-admin", "password"
	if ref := d.Spec.AdminPasswordSecretRef; ref != nil {
		adminName = ref.Name
		if ref.Key != "" {
			adminKey = ref.Key
		}
	}
	for _, ro := range pending {
		if err := e.ensureRODCJoinSecret(ctx, ro, adminName, adminKey); err != nil {
			return fmt.Errorf("rodc join secret for %s: %w", ro, err)
		}
	}
	return nil
}

func (e *Env) ensureRODCJoinSecret(ctx context.Context, roName, adminName, adminKey string) error {
	name := sambav1.RODCJoinSecretName(roName)
	// Already present and ours? leave it (create-only; the controller owns deletion). Refuse a foreign Secret.
	existing := &corev1.Secret{}
	switch err := e.Reader.Get(ctx, types.NamespacedName{Namespace: e.Namespace, Name: name}, existing); {
	case err == nil:
		if existing.Labels["app.kubernetes.io/managed-by"] != "cnds" {
			return fmt.Errorf("secret %s exists and is not managed by cnds; refusing to overwrite", name)
		}
		return nil
	case !apierrors.IsNotFound(err):
		return err
	}
	admin := &corev1.Secret{}
	if err := e.Reader.Get(ctx, types.NamespacedName{Namespace: e.Namespace, Name: adminName}, admin); err != nil {
		return fmt.Errorf("read admin secret %s: %w", adminName, err)
	}
	pw := admin.Data[adminKey]
	if len(pw) == 0 {
		return fmt.Errorf("admin secret %s has no %q", adminName, adminKey)
	}
	return e.Client.Create(ctx, &corev1.Secret{
		Name: name, Namespace: e.Namespace,
		Labels: map[string]string{"app.kubernetes.io/name": "samba-rodc-join", "app.kubernetes.io/managed-by": "cnds"},
		Type:   corev1.SecretTypeOpaque,
		Data:   map[string][]byte{"username": []byte("Administrator"), "password": pw},
	})
}
