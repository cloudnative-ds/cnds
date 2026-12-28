package updates

import (
	"context"
	"fmt"
	"strings"

	"github.com/cloudnative-ds/cnds/internal/updates/s3"
	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// exists reports whether a GUID is in the catalog (works for both the native and local stores).
func (s *MUStore) exists(guid string) bool {
	_, ok := s.indexByGUID[strings.ToLower(guid)]
	return ok
}

// s3blob fetches meta/<guid>.xml from the transit bucket.
type s3blob struct {
	ctx    context.Context
	bucket *s3.Store
}

func (b *s3blob) blob(guid string) (string, error) {
	data, err := b.bucket.GetBytes(b.ctx, store.MetaKey(guid))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// typeCodeFor maps a native Entry.Type name to the StoredPackageType code the offer graph uses.
func typeCodeFor(t string) int {
	switch t {
	case "Software":
		return typeSoftware
	case "Driver":
		return typeDriver
	case "Classification":
		return typeClassification
	case "Product":
		return typeProduct
	default: // Detectoid, Category, unknown → treated as non-software (not offered as a leaf)
		return typeDetectoid
	}
}

// loadNativeStore builds an MUStore from the Syncer's native index.json + S3 blobs (fetched lazily). Metadata
// (graph, types, titles, KB) comes from the in-memory index; raw blobs are pulled from S3 on demand.
func loadNativeStore(ctx context.Context, bucket *s3.Store) (*MUStore, error) {
	data, err := bucket.GetBytes(ctx, store.IndexKey)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", store.IndexKey, err)
	}
	ix, err := store.Unmarshal(data)
	if err != nil {
		return nil, fmt.Errorf("parse index: %w", err)
	}
	st := buildMUStore(ix.Entries, &s3blob{ctx: ctx, bucket: bucket})
	st.channel = ix.Channel
	return st, nil
}

// buildMUStore assembles an MUStore from catalog entries + a lazy blob source (S3 or OCI). supersededBy is
// DERIVED by inverting each entry's Supersedes across the set — never read from a stored field — so it is
// always correct as the catalog grows (a new month's cumulative marks the old one superseded without any
// rewrite). Shared by the native (S3) and OCI-registry stores.
func buildMUStore(entries []store.Entry, blobs blobSource) *MUStore {
	s := &MUStore{
		identityByIndex: map[int]Identity{},
		indexByGUID:     map[string]int{},
		typeByIndex:     map[int]int{},
		prereqsByIndex:  map[int][][]string{},
		supersededBy:    map[string][]int{},
		bundledChildren: map[int][]Identity{},
		rawByGUID:       map[string]string{}, // stays empty: blobs come from the blob source
		fullPathByGUID:  map[string]string{},
		native:          true,
		blobs:           blobs,
		title:           map[string]string{},
		kb:              map[string]string{},
		rawCache:        map[string]string{},
	}
	for i := range entries {
		e := &entries[i]
		guid := strings.ToLower(e.GUID)
		idx := i + 1 // 1-based synthetic package index
		s.identityByIndex[idx] = Identity{ID: guid, Revision: e.RevisionNumber}
		s.indexByGUID[guid] = idx
		s.typeByIndex[idx] = typeCodeFor(e.Type)
		s.title[guid] = e.Title
		s.kb[guid] = e.KB

		var groups [][]string
		for _, p := range e.Prerequisites {
			groups = append(groups, []string{strings.ToLower(p)})
		}
		for _, grp := range e.AtLeastOne {
			var lg []string
			for _, p := range grp {
				lg = append(lg, strings.ToLower(p))
			}
			if len(lg) > 0 {
				groups = append(groups, lg)
			}
		}
		if len(groups) > 0 {
			s.prereqsByIndex[idx] = groups
		}
		for _, c := range e.BundledChildren {
			s.bundledChildren[idx] = append(s.bundledChildren[idx], Identity{ID: strings.ToLower(c)})
		}
	}
	// Derive supersededBy from Supersedes across the catalog.
	for i := range entries {
		e := &entries[i]
		by := s.indexByGUID[strings.ToLower(e.GUID)]
		for _, old := range e.Supersedes {
			og := strings.ToLower(old)
			if _, ok := s.indexByGUID[og]; ok {
				s.supersededBy[og] = append(s.supersededBy[og], by)
			}
		}
	}
	return s
}
