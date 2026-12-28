package controller

import (
	"context"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

// restoreKitKinds are the Samba CR kinds captured in a backup's manifests bundle, in a dependency-friendly
// apply order (the domain first, then the objects that reference it). SambaDomainBackup is deliberately
// excluded (a backup should not re-create backups on restore). Each kind is scoped to the backed-up domain
// by its reference (buildRestoreKit), so a namespace may safely hold more than one domain.
var restoreKitKinds = []string{
	"SambaDomain",
	"SambaOrganizationalUnit",
	"SambaUser",
	"SambaGroup",
	"SambaGroupPolicy",
	"SambaServiceAccount",
	"SambaTrustedCA",
	"SambaCertEnrollment",
	"SambaGMSA",
	"SambaFileServer",
	"SambaRadius",
	"SambaFederation",
	"SambaDNSRecord",
}

// nestedName returns spec.<ref>.name of a CR (e.g. domainRef, accountRef), or "" if the ref is absent.
func nestedName(u *unstructured.Unstructured, ref string) string {
	n, _, _ := unstructured.NestedString(u.Object, "spec", ref, "name")
	return n
}

// neat strips the runtime fields a GET returns so the manifest is clean to re-apply (like `kubectl neat`):
// no status, no server-managed metadata, no operator finalizers/owner refs, no last-applied annotation.
func neat(u *unstructured.Unstructured) {
	unstructured.RemoveNestedField(u.Object, "status")
	for _, f := range []string{"uid", "resourceVersion", "generation", "creationTimestamp",
		"deletionTimestamp", "deletionGracePeriodSeconds", "managedFields", "ownerReferences",
		"selfLink", "generateName", "finalizers"} {
		unstructured.RemoveNestedField(u.Object, "metadata", f)
	}
	if annos, found, _ := unstructured.NestedStringMap(u.Object, "metadata", "annotations"); found {
		delete(annos, "kubectl.kubernetes.io/last-applied-configuration")
		if len(annos) == 0 {
			unstructured.RemoveNestedField(u.Object, "metadata", "annotations")
		} else {
			_ = unstructured.SetNestedStringMap(u.Object, annos, "metadata", "annotations")
		}
	}
}

// buildRestoreKit gathers the domain's declarative state. manifestsYAML is the SambaDomain and the Samba
// CRs that live in its namespace, neat'd and joined as a multi-document YAML ready to re-apply. restoreYAML
// (only when the backup also captures Data) is a SambaDomain pre-filled with spec.restore pointing at this
// backup's archive — a single `kubectl apply` for disaster recovery. The operator reads these CRs with its
// own client; it never touches the S3 credentials — the Job uploads the result.
func buildRestoreKit(ctx context.Context, c client.Client, d *sambav1.SambaDomain, b *sambav1.SambaDomainBackup) (manifestsYAML, restoreYAML string, err error) {
	var docs []string
	var domainDoc *unstructured.Unstructured
	// Scope the kit to the backed-up domain, so a namespace that holds more than one domain does not leak
	// another domain's CRs into this backup (and a restore would not clobber it). Every kit kind links to its
	// domain by spec.domainRef.name, except SambaFederation which points at a SambaServiceAccount
	// (spec.accountRef) — resolved via ownSAs, populated as the SA kind is processed (it comes first in
	// restoreKitKinds). Pods and other non-CR workloads are never captured (restoreKitKinds is CRs only).
	ownSAs := map[string]bool{}
	for _, kind := range restoreKitKinds {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(schema.GroupVersionKind{
			Group: sambav1.GroupVersion.Group, Version: sambav1.GroupVersion.Version, Kind: kind + "List"})
		if err := c.List(ctx, list, client.InNamespace(d.Namespace)); err != nil {
			return "", "", fmt.Errorf("list %s: %w", kind, err)
		}
		for i := range list.Items {
			item := list.Items[i]
			// List items don't always carry their own apiVersion/kind; set them so the YAML re-applies.
			item.SetGroupVersionKind(schema.GroupVersionKind{
				Group: sambav1.GroupVersion.Group, Version: sambav1.GroupVersion.Version, Kind: kind})
			switch kind {
			case "SambaDomain":
				if item.GetName() != d.Name {
					continue // another domain sharing the namespace
				}
				domainDoc = item.DeepCopy()
			case "SambaServiceAccount":
				if nestedName(&item, "domainRef") != d.Name {
					continue
				}
				ownSAs[item.GetName()] = true
			case "SambaFederation":
				if !ownSAs[nestedName(&item, "accountRef")] {
					continue // federation of another domain's service account
				}
			default:
				if nestedName(&item, "domainRef") != d.Name {
					continue
				}
			}
			neat(&item)
			y, err := yaml.Marshal(item.Object)
			if err != nil {
				return "", "", fmt.Errorf("marshal %s/%s: %w", kind, item.GetName(), err)
			}
			docs = append(docs, strings.TrimSpace(string(y)))
		}
	}
	manifestsYAML = strings.Join(docs, "\n---\n") + "\n"

	if b.Includes(sambav1.BackupData) && domainDoc != nil {
		var restoreSrc map[string]any
		if st := b.Spec.StorageTarget; st != nil {
			restoreSrc = map[string]any{"fromS3": map[string]any{
				"bucket": st.Bucket, "region": st.Region, "endpoint": st.Endpoint,
				"key":                  resources.BackupS3Key(b),
				"credentialsSecretRef": map[string]any{"name": st.CredentialsSecretRef.Name},
			}}
		} else {
			restoreSrc = map[string]any{"fromPVC": map[string]any{
				"claimName": resources.BackupClaimName(b), "fileName": resources.BackupFileName(b)}}
		}
		// Emit a SambaDomainRestore — the complete, user-facing restore path. A SambaDomain with an inline
		// spec.restore is an *internal* mechanism (data only, no CRs) and the operator rejects it when applied
		// directly, so the kit must not hand the user that shape. SambaDomainRestore reads the domain spec and
		// the CRs from the kit alongside the archive. It defaults here to reclaiming the original DC name (the
		// faithful "nothing changed" restore); switch to restoredDCName for a faster restore under a new name.
		sdr := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": sambav1.GroupVersion.String(),
			"kind":       "SambaDomainRestore",
			"metadata":   map[string]any{"name": domainDoc.GetName() + "-restore", "namespace": domainDoc.GetNamespace()},
			"spec": map[string]any{
				"source":                restoreSrc,
				"restoreOriginalDCName": true,
				"restoreObjects":        true,
			},
		}}
		y, err := yaml.Marshal(sdr.Object)
		if err != nil {
			return "", "", fmt.Errorf("marshal restore: %w", err)
		}
		restoreYAML = string(y)
	}
	return manifestsYAML, restoreYAML, nil
}
