package ocistore

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// AnnotationsForEntry builds the immutable manifest annotations for an update (never the derived supersededBy).
// Shared by the OCI export (serversync) and the OCI sink.
func AnnotationsForEntry(e *store.Entry) map[string]string {
	ann := map[string]string{AnnType: e.Type}
	set := func(k, v string) {
		if v != "" {
			ann[k] = v
		}
	}
	set(AnnKB, e.KB)
	set(AnnTitle, e.Title)
	if e.RevisionNumber > 0 {
		ann[AnnRevision] = fmt.Sprintf("%d", e.RevisionNumber)
	}
	set(AnnPublished, e.Created)
	set(AnnSupersedes, strings.Join(e.Supersedes, ","))
	set(AnnPrerequisites, strings.Join(e.Prerequisites, ","))
	set(AnnBundledChildren, strings.Join(e.BundledChildren, ","))
	if len(e.AtLeastOne) > 0 {
		if b, err := json.Marshal(e.AtLeastOne); err == nil {
			ann[AnnAtLeastOne] = string(b)
		}
	}
	return ann
}
