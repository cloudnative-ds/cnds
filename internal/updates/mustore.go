package updates

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/cloudnative-ds/cnds/internal/updates/msmeta"
)

// Package types, mirroring StoredPackageType in the MS reference (Metadata/PackageType.cs).
const (
	typeDetectoid      = 0
	typeClassification = 1
	typeProduct        = 2
	typeSoftware       = 3
	typeDriver         = 4
)

// Identity is a package identity: GUID + revision, as stored in the upsync store's .identities.json.
type Identity struct {
	ID        string `json:"ID"`
	Revision  int    `json:"Revision"`
	Partition string `json:"Partition"`
}

// MUStore is a faithful reader of the upsync metadata store (the format produced by the MS
// update-server-server-sync tool): identities (index<->identity), per-index types, and the JSON indexes
// (prerequisites, supersedence, bundles) plus the raw update XML. This replaces the ad-hoc catalog + the
// synthetic roots / hand-injected deployment properties that papered over not reading the store.
type MUStore struct {
	identityByIndex map[int]Identity   // package index -> identity
	indexByGUID     map[string]int     // GUID -> package index of the latest revision
	typeByIndex     map[int]int        // package index -> StoredPackageType
	prereqsByIndex  map[int][][]string // package index -> prerequisite groups (multi = AtLeastOne, trailing empty GUID = category)
	supersededBy    map[string][]int   // GUID -> indexes of packages that supersede it (present & non-empty => superseded)
	bundledChildren map[int][]Identity // package index -> the identities it bundles (IsBundle)
	rawByGUID       map[string]string  // GUID -> decoded raw update metadata XML (store "core" form; CBS leaves are stubs here)
	fullPathByGUID  map[string]string  // GUID -> path of its full metadata file (meta-extract: real CbsData + applicability), if available

	// Native S3-backed store (the Syncer's index.json + meta/<guid>.xml in an S3 transit bucket). When set,
	// metadata (type/title/KB/graph) comes from the in-memory index and the raw blobs are fetched lazily from
	// S3; the blob is the FULL metadata (GetUpdateData returns it whole), so there is no stub/full split.
	channel  string // lineage channel stamped in the loaded index (provenance), empty if none
	native   bool
	blobs    blobSource        // lazy raw-blob fetcher (S3), native only
	title    map[string]string // GUID -> title (native)
	kb       map[string]string // GUID -> KB number (native)
	rawCache map[string]string // GUID -> fetched blob cache (native)
	rawMu    sync.Mutex
}

// prereqsInclude reports whether package idx lists guid among its prerequisites (a direct prerequisite or a
// member of an AtLeastOne group). Used to test category membership, e.g. an update's classification. guid must
// be lower-case (prereqsByIndex stores lower-cased GUIDs).
func (s *MUStore) prereqsInclude(idx int, guid string) bool {
	for _, grp := range s.prereqsByIndex[idx] {
		if slices.Contains(grp, guid) {
			return true
		}
	}
	return false
}

// blobSource fetches a raw metadata blob by GUID (the native store's S3 meta/<guid>.xml).
type blobSource interface {
	blob(guid string) (string, error)
}

// fullMetaDirFlag points at a full-metadata dump (e.g. meta-extract) whose loose per-update XMLs carry the
// real CbsData + CbsPackageApplicabilityMetadata that the upsync index store omits (its CBS "cores" are stubs).
// When set, software-leaf cores/extended are served from there so the WUA can actually evaluate applicability.
var fullMetaDirFlag string

var reRootUpdateID = regexp.MustCompile(`UpdateIdentity\s+UpdateID="([0-9a-fA-F-]{36})"`)

// indexFullMeta maps each full-metadata file to the GUID of its root UpdateIdentity by reading only the file
// header (the identity sits at the top), so a multi-MB CBS file is not loaded until it is actually served.
func (s *MUStore) indexFullMeta(dir string) error {
	s.fullPathByGUID = map[string]string{}
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".xml") {
			return nil
		}
		f, err := os.Open(path) // #nosec G122 -- operator-owned update store tree, not attacker-controlled
		if err != nil {
			return nil
		}
		defer func() { _ = f.Close() }()
		head := make([]byte, 8192)
		n, _ := f.Read(head)
		if m := reRootUpdateID.FindSubmatch(head[:n]); m != nil {
			s.fullPathByGUID[strings.ToLower(string(m[1]))] = path
		}
		return nil
	})
}

// entryCount is the number of catalog entries loaded from the destination (a freshness signal for status).
func (s *MUStore) entryCount() int { return len(s.indexByGUID) }

// Channel returns the lineage channel stamped in the loaded catalog (empty if none).
func (s *MUStore) Channel() string { return s.channel }

// rawXML returns the raw metadata blob for a GUID. For the native S3 store it is fetched lazily from the
// transit bucket (meta/<guid>.xml) and cached; for the local upsync store it is the in-memory map value.
func (s *MUStore) rawXML(guid string) string {
	g := strings.ToLower(guid)
	if !s.native {
		return s.rawByGUID[g]
	}
	s.rawMu.Lock()
	if v, ok := s.rawCache[g]; ok {
		s.rawMu.Unlock()
		return v
	}
	s.rawMu.Unlock()
	v, err := s.blobs.blob(g)
	if err != nil {
		return ""
	}
	s.rawMu.Lock()
	s.rawCache[g] = v
	s.rawMu.Unlock()
	return v
}

// rawFull returns the full metadata XML for a GUID. In the native store the blob IS the full metadata
// (GetUpdateData returns it whole), so it is rawXML; in the local store it is the separate full-metadata dump.
func (s *MUStore) rawFull(guid string) string {
	if s.native {
		return s.rawXML(guid)
	}
	p := s.fullPathByGUID[strings.ToLower(guid)]
	if p == "" {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return msmeta.DecodeMetadata(b)
}

const emptyGUID = "00000000-0000-0000-0000-000000000000"

func loadMUStore(storeDir string) (*MUStore, error) {
	s := &MUStore{
		identityByIndex: map[int]Identity{},
		indexByGUID:     map[string]int{},
		typeByIndex:     map[int]int{},
		prereqsByIndex:  map[int][][]string{},
		supersededBy:    map[string][]int{},
		bundledChildren: map[int][]Identity{},
		rawByGUID:       map[string]string{},
	}

	// .identities.json : [{"Key":<index>,"Value":{"ID","Revision","Partition"}}]
	var idents []struct {
		Key   int      `json:"Key"`
		Value Identity `json:"Value"`
	}
	if err := readJSONFile(filepath.Join(storeDir, "identities", "MicrosoftUpdate", ".identities.json"), &idents); err != nil {
		return nil, fmt.Errorf("identities: %w", err)
	}
	for _, it := range idents {
		s.identityByIndex[it.Key] = it.Value
		if cur, ok := s.indexByGUID[strings.ToLower(it.Value.ID)]; !ok || it.Value.Revision > s.identityByIndex[cur].Revision {
			s.indexByGUID[strings.ToLower(it.Value.ID)] = it.Key
		}
	}

	// .types.json : {"<index>": <typecode>}
	var types map[string]int
	if err := readJSONFile(filepath.Join(storeDir, ".types.json"), &types); err != nil {
		return nil, fmt.Errorf("types: %w", err)
	}
	for k, v := range types {
		if i, err := strconv.Atoi(k); err == nil {
			s.typeByIndex[i] = v
		}
	}

	// .indexes.zip : JSON index streams.
	if err := s.loadIndexes(filepath.Join(storeDir, ".indexes.zip")); err != nil {
		return nil, fmt.Errorf("indexes: %w", err)
	}

	// Raw update XML from the delta section zips (0.zip, 1.zip, ...), keyed by root UpdateIdentity GUID.
	if err := s.loadRawXML(storeDir); err != nil {
		return nil, fmt.Errorf("raw xml: %w", err)
	}

	// Index the full-metadata dump (real CbsData/applicability for CBS leaves), served on demand.
	s.fullPathByGUID = map[string]string{}
	if fullMetaDirFlag != "" {
		if err := s.indexFullMeta(fullMetaDirFlag); err != nil {
			return nil, fmt.Errorf("full meta index: %w", err)
		}
	}
	return s, nil
}

func (s *MUStore) loadIndexes(zipPath string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	var (
		prereqRaw     map[string][][]string
		supersededRaw map[string][]int
		bundledRaw    map[string][]Identity
	)
	for _, f := range zr.File {
		switch {
		case strings.HasSuffix(f.Name, "mu-prerequisites"):
			if err := readJSONFromZip(f, &prereqRaw); err != nil {
				return err
			}
		case strings.HasSuffix(f.Name, "mu-is-superseded"):
			if err := readJSONFromZip(f, &supersededRaw); err != nil {
				return err
			}
		case strings.HasSuffix(f.Name, "mu-is-bundled"):
			if err := readJSONFromZip(f, &bundledRaw); err != nil {
				return err
			}
		}
	}
	for k, v := range prereqRaw {
		if i, err := strconv.Atoi(k); err == nil {
			s.prereqsByIndex[i] = v
		}
	}
	for k, v := range supersededRaw {
		s.supersededBy[strings.ToLower(k)] = v
	}
	for k, v := range bundledRaw {
		if i, err := strconv.Atoi(k); err == nil {
			s.bundledChildren[i] = v
		}
	}
	return nil
}

func (s *MUStore) loadRawXML(storeDir string) error {
	entries, _ := os.ReadDir(storeDir)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".zip") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if err := s.loadRawXMLFromZip(filepath.Join(storeDir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func (s *MUStore) loadRawXMLFromZip(zipPath string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".xml") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(rc) // #nosec G110 -- update metadata entry from the local verified store
		_ = rc.Close()
		raw := msmeta.DecodeMetadata(b)
		u, perr := msmeta.ParseUpdateIndex(raw)
		if perr == nil && u.UpdateID != "" {
			s.rawByGUID[strings.ToLower(u.UpdateID)] = raw
		}
	}
	return nil
}

// muGraph is the prerequisite graph over update GUIDs, mirroring PrerequisitesGraph in the MS reference:
// root = no prerequisites, leaf = no dependents, non-leaf = has both.
type muGraph struct {
	prereqsByGUID map[string][][]string // GUID -> prerequisite groups (lowercased GUIDs; trailing emptyGUID marks a category AtLeastOne)
	hasDependent  map[string]bool       // GUID -> something depends on it
	hasPrereq     map[string]bool       // GUID -> it has at least one prerequisite
}

func (s *MUStore) buildGraph() *muGraph {
	g := &muGraph{
		prereqsByGUID: map[string][][]string{},
		hasDependent:  map[string]bool{},
		hasPrereq:     map[string]bool{},
	}
	for idx, groups := range s.prereqsByIndex {
		id, ok := s.identityByIndex[idx]
		if !ok {
			continue
		}
		guid := strings.ToLower(id.ID)
		var lgroups [][]string
		for _, grp := range groups {
			var lg []string
			for _, p := range grp {
				lp := strings.ToLower(p)
				if lp == emptyGUID {
					continue // category marker, not a real prerequisite id
				}
				lg = append(lg, lp)
				g.hasDependent[lp] = true
			}
			if len(lg) > 0 {
				lgroups = append(lgroups, lg)
				g.hasPrereq[guid] = true
			}
		}
		g.prereqsByGUID[guid] = lgroups
	}
	return g
}

func (g *muGraph) isRoot(guid string) bool { return !g.hasPrereq[strings.ToLower(guid)] }
func (g *muGraph) isLeaf(guid string) bool { return !g.hasDependent[strings.ToLower(guid)] }

// prereqClosure returns the transitive set of GUIDs reachable by following prerequisites up from the seeds
// (seeds included). Used to prune the served category tree to only what the offered updates actually need: a
// full MS-WSUSSS mirror carries ~4272 categories, but a client only needs the categories/detectoids on the
// prerequisite path of the updates it is offered. Serving the whole tree makes the WUA loop on the non-leaf
// phase (it never converges to the leaves).
func (s *MUStore) prereqClosure(seeds []string) map[string]bool {
	seen := map[string]bool{}
	var visit func(string)
	visit = func(guid string) {
		lg := strings.ToLower(guid)
		if seen[lg] {
			return
		}
		if _, ok := s.indexByGUID[lg]; !ok {
			return // not a member of the store
		}
		seen[lg] = true
		idx := s.indexByGUID[lg]
		for _, grp := range s.prereqsByIndex[idx] {
			for _, p := range grp {
				if p != "" {
					visit(p)
				}
			}
		}
		// Also follow every GUID referenced in the node's metadata (applicability-rule UpdateIdentity refs,
		// bundle members, …) so the served tree is closed under references — a category/detectoid whose
		// applicability rule points at a pruned node makes the WUA fault (E_POINTER) during the scan.
		for _, ref := range reGUIDRef.FindAllString(s.rawXML(lg), -1) {
			rl := strings.ToLower(ref)
			if rl != lg {
				visit(rl)
			}
		}
	}
	for _, g := range seeds {
		visit(g)
	}
	return seen
}

// reGUIDRef matches a bare UUID (any GUID referenced in update metadata).
var reGUIDRef = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// includeSupersededFlag, when set, keeps superseded software leaves in the offer. A real Windows update server can serve
// superseded updates; on a very old client (below the servicing checkpoint) the only applicable updates are
// older, superseded ones, so this is needed to surface anything there.
var includeSupersededFlag bool

// softwareLeaves returns the GUIDs of leaf Software updates. Superseded ones are excluded (mirroring
// SoftwareLeafUpdateGuids in the MS reference) unless includeSupersededFlag is set.
func (s *MUStore) softwareLeaves(g *muGraph) []string {
	var out []string
	for guid, idx := range s.indexByGUID {
		if s.typeByIndex[idx] != typeSoftware {
			continue
		}
		if !g.isLeaf(guid) {
			continue
		}
		if !includeSupersededFlag {
			if sup, ok := s.supersededBy[guid]; ok && len(sup) > 0 {
				continue // superseded
			}
		}
		out = append(out, guid)
	}
	return out
}

var reStoreTitle = regexp.MustCompile(`<upd:Title>(.*?)</upd:Title>`)
var reStoreKB = regexp.MustCompile(`\(KB(\d+)\)`)

// titleOf returns the update's human title, from the in-memory index (native) or by parsing the blob (local).
func (s *MUStore) titleOf(guid string) string {
	g := strings.ToLower(guid)
	if s.native {
		return s.title[g]
	}
	if m := reStoreTitle.FindStringSubmatch(s.rawByGUID[g]); m != nil {
		return m[1]
	}
	return ""
}

// kbOf returns the KB article number (without the "KB" prefix), from the index (native) or the blob (local).
func (s *MUStore) kbOf(guid string) string {
	g := strings.ToLower(guid)
	if s.native {
		return s.kb[g]
	}
	if m := reStoreKB.FindStringSubmatch(s.rawByGUID[g]); m != nil {
		return m[1]
	}
	return ""
}

// guidsForKB returns the GUIDs of the updates whose title carries the given KB article number, e.g. kb="5019081"
// matches a title "...Cumulative Update... (KB5019081)". The offer's bundle expansion then adds the parent or
// payload partner, so passing either the deployable parent or its payload KB match surfaces the update.
func (s *MUStore) guidsForKB(kb string) []string {
	var out []string
	if s.native {
		for guid, k := range s.kb {
			if k == kb {
				out = append(out, guid)
			}
		}
		return out
	}
	needle := "(KB" + kb + ")"
	for guid, raw := range s.rawByGUID {
		if strings.Contains(raw, needle) {
			out = append(out, guid)
		}
	}
	return out
}

func readJSONFile(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(trimBOM(b), v)
}

func readJSONFromZip(f *zip.File, v any) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	b, _ := io.ReadAll(rc) // #nosec G110 -- JSON entry from the local verified store
	return json.Unmarshal(trimBOM(b), v)
}

func trimBOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}
