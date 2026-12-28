package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
)

// finalizerPrefix is the owner of every finalizer cnds sets.
const finalizerPrefix = "cnds.dev/"

// sambaKinds is every cnds CRD kind that may carry a samba finalizer. Listed explicitly so the strip is
// controlled and independent of discovery.
var sambaKinds = []string{
	"SambaDomain", "SambaDomainBackup", "SambaFileServer", "SambaRadius",
	"SambaOrganizationalUnit", "SambaGroup", "SambaUser", "SambaDNSRecord",
	"SambaGroupPolicy", "SambaTrustedCA", "SambaGMSA",
}

// stripFinalizers removes every cnds.dev/* finalizer from every samba CR in the watched
// namespaces. It is a MANUAL last-resort escape-hatch (`/manager strip-finalizers`, reusing the operator
// image and ServiceAccount), NOT a Helm pre-delete hook: the normal teardown deletes the CRs while the
// operator still runs (docs/lifecycle.md). An automatic hook would strip on every `helm uninstall` and let
// everything delete without the "back up, then delete the CRs" discipline. It exists so that if a deletion
// does wedge (finalizers cleared by an agent/operator that is about to be removed), the admin can unblock it.
// On uninstall the DCs and their volumes are torn down with everything else, so the AD is destroyed
// wholesale — clearing finalizers here orphans nothing.
//
// sambaKinds below is matched by the cnds.dev/* PREFIX, so a new finalizer on a listed kind is
// covered automatically; a new CRD that sets a finalizer must be ADDED to sambaKinds.
func stripFinalizers() error {
	// main sets the logger only after flag parsing, past the subcommand guard, so set it here for visibility.
	ctrl.SetLogger(zap.New(zap.UseDevMode(true)))
	nsEnv := os.Getenv("WATCH_NAMESPACES")
	if strings.TrimSpace(nsEnv) == "" {
		return fmt.Errorf("WATCH_NAMESPACES is required")
	}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	cl, err := client.New(cfg, client.Options{})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	var firstErr error
	for ns := range strings.SplitSeq(nsEnv, ",") {
		ns = strings.TrimSpace(ns)
		if ns == "" {
			continue
		}
		for _, kind := range sambaKinds {
			list := &unstructured.UnstructuredList{}
			list.SetGroupVersionKind(schema.GroupVersionKind{Group: "cnds.dev", Version: "v1alpha1", Kind: kind + "List"})
			if err := cl.List(ctx, list, client.InNamespace(ns)); err != nil {
				// A CRD that is absent or that we cannot list is not fatal: keep clearing the rest.
				setupLog.Info("strip-finalizers: list skipped", "kind", kind, "namespace", ns, "err", err.Error())
				continue
			}
			for i := range list.Items {
				item := &list.Items[i]
				keep := kept(item.GetFinalizers())
				if len(keep) == len(item.GetFinalizers()) {
					continue
				}
				// Merge patch (no resourceVersion) so a concurrent change does not make it conflict — the
				// operator is being removed, so last-write-wins on finalizers is exactly what we want.
				data, _ := json.Marshal(map[string]any{"metadata": map[string]any{"finalizers": keep}})
				if err := cl.Patch(ctx, item, client.RawPatch(types.MergePatchType, data)); err != nil && !apierrors.IsNotFound(err) {
					setupLog.Error(err, "strip-finalizers: patch failed", "kind", kind, "namespace", ns, "name", item.GetName())
					if firstErr == nil {
						firstErr = err
					}
					continue
				}
				setupLog.Info("strip-finalizers: cleared", "kind", kind, "namespace", ns, "name", item.GetName())
			}
		}
	}
	return firstErr
}

// kept returns the finalizers that are not cnds's.
func kept(fin []string) []string {
	var out []string
	for _, f := range fin {
		if !strings.HasPrefix(f, finalizerPrefix) {
			out = append(out, f)
		}
	}
	return out
}
