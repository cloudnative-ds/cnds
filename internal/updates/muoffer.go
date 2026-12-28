package updates

import (
	"cmp"
	"log"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/cloudnative-ds/cnds/internal/updates/msmeta"
	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// debugResp, when UPDATE_SERVER_DEBUG_RESP is set, logs each non-leaf SyncUpdates response (for protocol debugging).
var debugResp = os.Getenv("UPDATE_SERVER_DEBUG_RESP") != ""

// leafLimitFlag bounds how many software leaves the offer serves (set from -leaf-limit); 0 = all.
var leafLimitFlag int

// leafBiggestFirst offers the largest leaves first (OS cumulatives) instead of the smallest (NDP/small).
var leafBiggestFirst bool

// leafGUIDsFlag, when set, restricts the offered software leaves to exactly these GUIDs (targeted testing).
var leafGUIDsFlag []string

// muOffer is a faithful port of the MS ClientSyncWebService software-sync offer logic, driven by the real
// upsync store (MUStore) and its prerequisite graph — no synthetic roots, no hand-injected properties: the
// real updates, the real graph, the real supersedence/bundle relationships.
type muOffer struct {
	store   *MUStore
	graph   *muGraph
	selfURL string

	rootGUIDs     []string
	nonLeafGUIDs  []string
	softLeaves    []string            // non-superseded software leaves
	bundleChild   map[string][]string // parent GUID -> child GUIDs
	isBundled     map[string]bool     // GUID is bundled by some parent
	parentOf      map[string]string   // bundled child GUID -> its parent GUID
	unresolvedKBs []string            // KBs requested via leaf-guids "kb:N" that matched no update in the store

	// Approval policy (strict Windows client-side targeting). When approvals != nil, a client is offered only the
	// software leaves approved for its target group; approvedByGroup holds the resolved+bundle-expanded GUID set
	// per group ("*" applies to every group). nil approvals = unmanaged store => offer everything (legacy).
	approvals       *store.Approvals
	approvedByGroup map[string]map[string]bool

	coreCache     map[string]string // GUID -> transformed core fragment from the store stub metadata
	fullCoreCache map[string]string // GUID -> transformed core fragment from the FULL metadata (real CBS applicability)
	cacheMu       sync.Mutex
	leafLimit     int // cap on total software leaves offered (0 = all); bounds a scan since CBS cores are huge
}

// fullCore returns the core fragment built from the full metadata (real CbsData + CbsPackageApplicabilityMetadata)
// when available, falling back to the store-stub core otherwise. CBS full cores are multi-MB, so it is cached.
func (o *muOffer) fullCore(guid string) string {
	o.cacheMu.Lock()
	c, ok := o.fullCoreCache[guid]
	o.cacheMu.Unlock()
	if ok {
		return c
	}
	if raw := o.store.rawFull(guid); raw != "" {
		c, _ = msmeta.CoreFragment(raw)
	} else {
		c = o.core(guid)
	}
	o.cacheMu.Lock()
	o.fullCoreCache[guid] = c
	o.cacheMu.Unlock()
	return c
}

// prewarm transforms (in parallel) the core fragments of the updates that will be offered, so the live scan
// only has to send cached cores instead of DOM-transforming multi-MB CBS metadata per round.
func (o *muOffer) prewarm(guids []string) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for _, guid := range guids {
		wg.Add(1)
		sem <- struct{}{}
		go func(g string) {
			defer wg.Done()
			defer func() { <-sem }()
			o.core(g)
		}(guid)
	}
	wg.Wait()
}

// prewarmFull transforms (in parallel) the FULL core fragments of the offered leaves, so the scan serves the
// cached CBS applicability metadata instead of re-parsing multi-MB XML per round.
func (o *muOffer) prewarmFull(guids []string) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, guid := range guids {
		wg.Add(1)
		sem <- struct{}{}
		go func(g string) {
			defer wg.Done()
			defer func() { <-sem }()
			o.fullCore(g)
		}(guid)
	}
	wg.Wait()
}

// responseByteBudget caps a single SyncUpdates response; CBS leaf cores are multi-MB, so a count cap alone
// yields 100s-of-MB responses. We stop a phase early and set Truncated so the client re-syncs.
const responseByteBudget = 6 << 20 // 6 MiB

func (o *muOffer) core(guid string) string {
	o.cacheMu.Lock()
	c, ok := o.coreCache[guid]
	o.cacheMu.Unlock()
	if ok {
		return c
	}
	c, _ = msmeta.CoreFragment(o.store.rawXML(guid))
	o.cacheMu.Lock()
	o.coreCache[guid] = c
	o.cacheMu.Unlock()
	return c
}

func newMUOffer(st *MUStore, selfURL string, approvals *store.Approvals) *muOffer {
	g := st.buildGraph()
	o := &muOffer{store: st, graph: g, selfURL: selfURL, bundleChild: map[string][]string{}, isBundled: map[string]bool{}, parentOf: map[string]string{}, coreCache: map[string]string{}, fullCoreCache: map[string]string{}, leafLimit: leafLimitFlag, approvals: approvals}
	for guid := range st.indexByGUID {
		switch {
		case g.isRoot(guid):
			o.rootGUIDs = append(o.rootGUIDs, guid)
		case g.hasPrereq[guid] && g.hasDependent[guid]:
			o.nonLeafGUIDs = append(o.nonLeafGUIDs, guid)
		}
	}
	// Build the bundle relationships first: a deployable update is the bundle PARENT (surfaced, action Install);
	// its payload is the bundled CHILD (action Bundle). The WUA only surfaces a child when its parent is also
	// offered, so a forced child alone never appears — we must pair them.
	for idx, children := range st.bundledChildren {
		id, ok := st.identityByIndex[idx]
		if !ok {
			continue
		}
		parent := strings.ToLower(id.ID)
		for _, c := range children {
			cg := strings.ToLower(c.ID)
			o.bundleChild[parent] = append(o.bundleChild[parent], cg)
			o.isBundled[cg] = true
			o.parentOf[cg] = parent
		}
	}

	if len(leafGUIDsFlag) > 0 {
		// Explicit leaf list (targeted testing): offer exactly these, bypassing the leaf/superseded filters, but
		// expand each to its whole bundle (parent + children) so a forced child's parent is offered to surface it.
		want := map[string]bool{}
		add := func(g string) {
			lg := strings.ToLower(strings.TrimSpace(g))
			if lg != "" && st.exists(lg) && !want[lg] {
				want[lg] = true
				o.softLeaves = append(o.softLeaves, lg)
			}
		}
		// A token may be a GUID or a "kb:<number>" marker the operator passes (it holds no metadata); resolve a
		// KB to the matching update GUIDs from the store titles.
		var guids []string
		for _, g := range leafGUIDsFlag {
			t := strings.ToLower(strings.TrimSpace(g))
			if after, ok := strings.CutPrefix(t, "kb:"); ok {
				kb := after
				m := st.guidsForKB(kb)
				if len(m) == 0 {
					o.unresolvedKBs = append(o.unresolvedKBs, kb) // requested but absent from the store
				}
				guids = append(guids, m...)
			} else if t != "" {
				guids = append(guids, t)
			}
		}
		for _, lg := range guids {
			add(lg)
			if p := o.parentOf[lg]; p != "" { // a child -> add its parent (so the WUA surfaces it)
				add(p)
			}
			for _, c := range o.bundleChild[lg] { // a parent -> add its children
				add(c)
			}
		}
	} else {
		o.softLeaves = st.softwareLeaves(g)
		// Offer smaller updates first (or biggest-first): small/NDP cores before multi-MB OS cumulative cores.
		slices.SortFunc(o.softLeaves, func(a, b string) int {
			if leafBiggestFirst {
				return cmp.Compare(len(st.rawByGUID[b]), len(st.rawByGUID[a]))
			}
			return cmp.Compare(len(st.rawByGUID[a]), len(st.rawByGUID[b]))
		})
	}

	// Prune the served category tree to the prerequisite closure of the offerable software leaves. A full
	// MS-WSUSSS mirror carries ~4272 categories (hundreds of roots/non-leaves); a client only needs those on
	// the prereq path of the updates we offer. Without pruning the WUA loops on the non-leaf phase and never
	// reaches the leaves.
	needed := st.prereqClosure(o.softLeaves)
	keep := func(in []string) []string {
		out := in[:0:0]
		for _, g := range in {
			if needed[g] {
				out = append(out, g)
			}
		}
		return out
	}
	nRoots, nNon := len(o.rootGUIDs), len(o.nonLeafGUIDs)
	o.rootGUIDs = keep(o.rootGUIDs)
	o.nonLeafGUIDs = keep(o.nonLeafGUIDs)
	log.Printf("tree pruned to offered closure: roots %d->%d, nonLeaves %d->%d (needed=%d)", nRoots, len(o.rootGUIDs), nNon, len(o.nonLeafGUIDs), len(needed))

	// Resolve the approval policy into a per-group GUID set (strict client-side targeting). Each approved KB/GUID is
	// expanded to its whole bundle (parent + children) so the WUA surfaces the deployable update.
	if approvals != nil {
		o.approvedByGroup = map[string]map[string]bool{}
		for group, ga := range approvals.Groups {
			o.approvedByGroup[group] = o.resolveApproved(ga)
		}
		log.Printf("approvals loaded: strict targeting, %d group(s) %v", len(o.approvedByGroup), approvalGroupNames(o.approvedByGroup))
	}

	// Pre-transform the cores that will be offered so the live scan only has to send them. Under an approval
	// policy only approved leaves can be offered (any group), so warm just those — not all non-superseded
	// leaves (a full mirror has hundreds of multi-MB CBS cores; warming them all would stall startup).
	offered := o.softLeaves
	if approvals != nil {
		seen := map[string]bool{}
		offered = nil
		for _, set := range o.approvedByGroup {
			for g := range set {
				if o.store.typeByIndex[o.store.indexByGUID[g]] == typeSoftware && !seen[g] {
					seen[g] = true
					offered = append(offered, g)
				}
			}
		}
	}
	if o.leafLimit > 0 && len(offered) > o.leafLimit {
		offered = offered[:o.leafLimit]
	}
	warm := append([]string{}, o.rootGUIDs...)
	warm = append(warm, o.nonLeafGUIDs...)
	log.Printf("prewarming %d stub cores (roots+nonLeaves) + %d full leaf cores...", len(warm), len(offered))
	o.prewarm(warm)
	// Offered software leaves use the FULL metadata (real CBS applicability), warmed separately.
	o.prewarmFull(offered)
	log.Printf("prewarm done")
	return o
}

// expandBundle adds g and its whole bundle (parent + children) to set, when present in the store.
func (o *muOffer) expandBundle(set map[string]bool, g string) {
	lg := strings.ToLower(strings.TrimSpace(g))
	if lg == "" || !o.store.exists(lg) {
		return
	}
	set[lg] = true
	if p := o.parentOf[lg]; p != "" {
		set[p] = true
	}
	for _, c := range o.bundleChild[lg] {
		set[c] = true
	}
}

// resolveApproved turns one group's approvals (KBs + GUIDs) into the concrete set of approved GUIDs, each
// expanded to its bundle. KBs are resolved against the store's titles.
func (o *muOffer) resolveApproved(ga store.GroupApproval) map[string]bool {
	set := map[string]bool{}
	for _, kb := range ga.KBs {
		for _, g := range o.store.guidsForKB(strings.TrimSpace(kb)) {
			o.expandBundle(set, g)
		}
	}
	for _, g := range ga.GUIDs {
		o.expandBundle(set, g)
	}
	// Classification rules: approve every software leaf that belongs to the classification, i.e. whose
	// prerequisite graph includes the classification's category GUID. New updates in the classification are
	// picked up automatically on the next catalog load.
	for _, name := range ga.Classifications {
		cg := strings.ToLower(store.ClassificationGUIDs[strings.ToLower(strings.TrimSpace(name))])
		if cg == "" {
			continue
		}
		for guid, idx := range o.store.indexByGUID {
			if o.store.typeByIndex[idx] == typeSoftware && o.store.prereqsInclude(idx, cg) {
				o.expandBundle(set, guid)
			}
		}
	}
	return set
}

func approvalGroupNames(m map[string]map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// approvedLeavesFor returns the software leaves offered to a client in the given target group. With no approval
// policy loaded the store is unmanaged and everything is offered (legacy). Otherwise it is strict: only leaves
// approved for this group or for every group ("*"). A group with no approvals is offered nothing.
func (o *muOffer) approvedLeavesFor(group string) []string {
	if o.approvals == nil {
		return o.softLeaves
	}
	allowed := map[string]bool{}
	for g := range o.approvedByGroup[group] {
		allowed[g] = true
	}
	for g := range o.approvedByGroup[store.ApprovalAllGroups] {
		allowed[g] = true
	}
	var out []string
	for _, lg := range o.softLeaves {
		if allowed[lg] {
			out = append(out, lg)
		}
	}
	return out
}

var reTargetGroup = regexp.MustCompile(`(?s)<targetGroupName>\s*([^<]*)</targetGroupName>`)

// targetGroupFromRequest extracts the client's client target group (client-side targeting) from a SyncUpdates
// body; empty (no GPO TargetGroup) is the default "Unassigned" group.
func targetGroupFromRequest(body string) string {
	if m := reTargetGroup.FindStringSubmatch(body); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// OfferedUpdate describes one software-leaf update the server offers, for status/metrics.
type OfferedUpdate struct {
	GUID     string `json:"guid"`
	KB       string `json:"kb,omitempty"`
	Title    string `json:"title,omitempty"`
	IsBundle bool   `json:"isBundle"`
}

// offeredUpdates returns the software leaves currently offered (bounded by leafLimit), with their KB + title,
// skipping bundled children (the deployable parent is what a client surfaces).
func (o *muOffer) offeredUpdates() []OfferedUpdate {
	// Report what a default ("Unassigned") client is actually offered under the approval policy, so the status
	// reflects the strict per-group reality (nothing approved => nothing offered), not the whole catalog.
	leaves := o.approvedLeavesFor("")
	if o.leafLimit > 0 && len(leaves) > o.leafLimit {
		leaves = leaves[:o.leafLimit]
	}
	var out []OfferedUpdate
	for _, g := range leaves {
		if o.isBundled[g] {
			continue // the payload child; its parent represents the update
		}
		out = append(out, OfferedUpdate{
			GUID:     g,
			KB:       o.store.kbOf(g),
			Title:    o.store.titleOf(g),
			IsBundle: len(o.bundleChild[g]) > 0,
		})
	}
	return out
}

func (o *muOffer) rev(guid string) int { return o.store.indexByGUID[strings.ToLower(guid)] }

func (o *muOffer) guidForRev(rev int) string {
	if id, ok := o.store.identityByIndex[rev]; ok {
		return strings.ToLower(id.ID)
	}
	return ""
}

var muIntRe = regexp.MustCompile(`<int>(\d+)</int>`)

// installedFromRequest maps the revision ids (= store package indexes) the client reports as installed or
// cached back to GUIDs.
func (o *muOffer) installedFromRequest(body string) map[string]bool {
	have := map[string]bool{}
	for _, m := range muIntRe.FindAllStringSubmatch(body, -1) {
		n, _ := strconv.Atoi(m[1])
		if gg := o.guidForRev(n); gg != "" {
			have[gg] = true
		}
	}
	return have
}

// applicable reports whether every prerequisite group of guid is satisfied by the installed set (each group is
// an AtLeastOne: at least one member installed; a simple prerequisite is a group of one).
func (o *muOffer) applicable(guid string, installed map[string]bool) bool {
	for _, grp := range o.graph.prereqsByGUID[strings.ToLower(guid)] {
		ok := false
		for _, p := range grp {
			// A software prerequisite (a real prior update) must actually be installed. A DETECTOID or CATEGORY
			// prerequisite (e.g. "Windows Server 2022", an EOL/version detectoid) is evaluated CLIENT-SIDE by the
			// WUA via its own applicability rules — the server must NOT require it in the installed set, or it
			// wrongly withholds every CU whose prereqs are detectoids. Offer it; the client decides.
			if installed[p] || !o.isSoftwarePrereq(p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// isSoftwarePrereq reports whether a prerequisite GUID is itself a software update (so it must be installed),
// as opposed to a detectoid/category the client evaluates. An unknown GUID is treated as non-software (lenient:
// the server cannot gate on something absent from the store; the client's own applicability check is authoritative).
func (o *muOffer) isSoftwarePrereq(guid string) bool {
	idx, ok := o.store.indexByGUID[strings.ToLower(guid)]
	if !ok {
		return false
	}
	return o.store.typeByIndex[idx] == typeSoftware
}

// SyncUpdates answers one client SyncUpdates request with the four-phase priority: roots, then applicable
// non-leaf updates, then applicable bundled leaves, then applicable software leaves. Each of the first three
// phases returns immediately with Truncated=true if it added anything, so the client re-syncs and walks the
// whole tree before the installable leaves are offered.
func (o *muOffer) SyncUpdates(body string) string {
	installed := o.installedFromRequest(body)

	// Phases 1-3 always set Truncated when they add anything, so the client re-syncs and walks the tree. The
	// catalog tree (roots + non-leaves) is served to everyone; only the software leaves are approval-gated.
	if phase, _ := o.collect(o.rootGUIDs, installed, false, false); len(phase) > 0 {
		return o.response(phase, "Evaluate", "15000", false, true)
	}
	if phase, _ := o.collect(o.nonLeafGUIDs, installed, true, false); len(phase) > 0 {
		return o.response(phase, "Evaluate", "15000", false, true)
	}

	// Software leaves: strictly those approved for this client's target group (client-side targeting), then
	// bounded by leafLimit (CBS cores are multi-MB; a scan can't serve all of them quickly).
	group := targetGroupFromRequest(body)
	leaves := o.approvedLeavesFor(group)
	if o.approvals != nil {
		log.Printf("SyncUpdates: targetGroup=%q -> %d approved leaves (of %d in store)", group, len(leaves), len(o.softLeaves))
	}
	if o.leafLimit > 0 && len(leaves) > o.leafLimit {
		leaves = leaves[:o.leafLimit]
	}
	var bundled, standalone []string
	for _, guid := range leaves {
		if o.isBundled[guid] {
			bundled = append(bundled, guid)
		} else {
			standalone = append(standalone, guid)
		}
	}
	if phase, _ := o.collect(bundled, installed, true, true); len(phase) > 0 {
		return o.response(phase, "Bundle", "20001", true, true)
	}
	phase, more := o.collect(standalone, installed, true, true)
	log.Printf("standalone leaf phase: %d candidates, %d offered (installed-set size=%d), picked=%v", len(standalone), len(phase), len(installed), phase)
	return o.response(phase, "Install", "20002", true, more)
}

// collect returns the candidates not yet installed/cached (and, when gate is set, applicable), up to the byte
// budget of their core fragments; more is true if the budget cut the list short (so Truncated is set).
func (o *muOffer) collect(guids []string, installed map[string]bool, gate, leaf bool) (picked []string, more bool) {
	size := 0
	for _, guid := range guids {
		if installed[guid] {
			continue
		}
		if gate && !o.applicable(guid, installed) {
			if leaf && debugResp {
				var unmet [][]string
				for _, grp := range o.graph.prereqsByGUID[strings.ToLower(guid)] {
					sat := false
					for _, p := range grp {
						if installed[p] {
							sat = true
							break
						}
					}
					if !sat {
						unmet = append(unmet, grp)
					}
				}
				log.Printf("DEBUG_LEAF skip NOT-APPLICABLE guid=%s kb=%s unmet_prereq_groups=%v", guid, o.store.kbOf(guid), unmet)
			}
			continue
		}
		var cl int
		if leaf {
			cl = len(o.fullCore(guid))
		} else {
			cl = len(o.core(guid))
		}
		if leaf && debugResp {
			log.Printf("DEBUG_LEAF candidate guid=%s kb=%s coreLen=%d bundled=%v", guid, o.store.kbOf(guid), cl, o.isBundled[guid])
		}
		if cl == 0 {
			// No metadata available for this GUID (e.g. a tree node whose metadata blob is absent from the
			// store): never emit an empty <Xml> core — the WUA's PopulateDataStore null-refs (E_POINTER) on it
			// and the whole scan fails. Skip it; a real offer only includes updates we can actually describe.
			continue
		}
		if len(picked) > 0 && size+cl > responseByteBudget {
			more = true
			break
		}
		picked = append(picked, guid)
		size += cl
	}
	return picked, more
}

func (o *muOffer) response(guids []string, action, depID string, leaf, truncated bool) string {
	var sb strings.Builder
	sb.WriteString(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>`)
	sb.WriteString(`<SyncUpdatesResponse xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">`)
	sb.WriteString(`<SyncUpdatesResult><NewUpdates>`)
	for _, guid := range guids {
		var core string
		if leaf {
			// Software leaves are served from the FULL metadata (real CBS applicability), plus the deployable
			// serving properties (ExplicitlyDeployable) the transformer drops and the WUA needs to surface them.
			core = ensureDeployable(o.fullCore(guid))
		} else {
			core = o.core(guid)
		}
		writeUpdateInfo(&sb, strconv.Itoa(o.rev(guid)), action, depID, leaf, core)
	}
	sb.WriteString(`</NewUpdates><Truncated>` + strconv.FormatBool(truncated) + `</Truncated>`)
	sb.WriteString(`<DriverSyncNotNeeded>false</DriverSyncNotNeeded></SyncUpdatesResult>`)
	sb.WriteString(`</SyncUpdatesResponse></s:Body></s:Envelope>`)
	out := normalize(sb.String())
	if debugResp {
		log.Printf("DEBUG_RESP action=%s leaf=%v n=%d trunc=%v:\n%s", action, leaf, len(guids), truncated, out)
	}
	return out
}

// ExtendedUpdateInfo serves the extended + localized fragments and file locations for the requested revision
// ids, straight from the real update metadata.
func (o *muOffer) ExtendedUpdateInfo(body string) string {
	var sb strings.Builder
	sb.WriteString(`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>`)
	sb.WriteString(`<GetExtendedUpdateInfoResponse xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">`)
	sb.WriteString(`<GetExtendedUpdateInfoResult><Updates>`)
	var files []msmeta.File
	var reqGUIDs []string
	for _, m := range muIntRe.FindAllStringSubmatch(body, -1) {
		n, _ := strconv.Atoi(m[1])
		guid := o.guidForRev(n)
		reqGUIDs = append(reqGUIDs, guid)
		// Prefer the full metadata (real CbsData / FileLocations) for CBS leaves; fall back to the store stub.
		raw := o.store.rawFull(guid)
		if raw == "" {
			raw = o.store.rawXML(guid)
		}
		if raw == "" {
			continue
		}
		// Serve the MS-faithful transformed extended fragment: StripNamespacesFromXml reduces xsi:type to a
		// plain type="cbs:Cbs" and drops xmlns declarations (UpdateXmlTransformer.cs); the WUA expects exactly
		// that stripped form, so no verbatim HSD re-injection.
		ext, _ := msmeta.ExtendedFragment(raw)
		loc, _ := msmeta.LocalizedProperties(raw, "en", "en-us")
		sb.WriteString(`<Update><ID>` + strconv.Itoa(n) + `</ID><Xml>` + escapeXML(ext) + `</Xml></Update>`)
		if loc != "" {
			sb.WriteString(`<Update><ID>` + strconv.Itoa(n) + `</ID><Xml>` + escapeXML(loc) + `</Xml></Update>`)
		}
		if u, err := msmeta.ParseUpdate(raw); err == nil {
			files = append(files, u.Files...)
		}
	}
	sb.WriteString(`</Updates><FileLocations>`)
	for _, f := range files {
		sb.WriteString(`<FileLocation><FileDigest>` + f.DigestSHA1 + `</FileDigest>`)
		sb.WriteString(`<Url>` + o.selfURL + `/content/` + f.Name + `</Url></FileLocation>`)
	}
	sb.WriteString(`</FileLocations></GetExtendedUpdateInfoResult></GetExtendedUpdateInfoResponse></s:Body></s:Envelope>`)
	log.Printf("GetExtendedUpdateInfo requested for GUIDs: %v", reqGUIDs)
	return normalize(sb.String())
}
