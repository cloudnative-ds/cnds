package directoryctl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
	"github.com/cloudnative-ds/cnds/internal/gpo"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

// GPOReconciler applies SambaGroupPolicy resources. The GPO is built locally (no privileged samba-tool gpo
// create/load): groupPolicyContainer via ldbadd, Registry.pol and GPT.INI written directly, ACLs fixed with
// sysvolreset, links set with `samba-tool gpo setlink -H sam.ldb`.
type GPOReconciler struct{ *Env }

func (r *GPOReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}
	r.Syncs.Add(1)
	p := &sambav1.SambaGroupPolicy{}
	if err := r.Client.Get(ctx, req.NamespacedName, p); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if !r.mine(p.Spec.DomainRef) {
		return ctrl.Result{}, nil
	}
	if gone, err := r.finalizeGPO(ctx, p); gone || err != nil {
		return ctrl.Result{}, err
	}
	before := p.Status.DeepCopy()
	err := r.applyGPO(ctx, p)
	res := r.result(&p.Status.Conditions, p.Generation, err)
	p.Status.ObservedGeneration = p.Generation
	if !equality.Semantic.DeepEqual(before, &p.Status) {
		if uerr := r.Client.Status().Update(ctx, p); uerr != nil {
			return ctrl.Result{}, uerr
		}
	}
	return res, nil
}

// sysvolDir is the on-disk GPT folder of a GPO. status.GUID feeds this filesystem path, so a malformed
// value (e.g. one containing "..") must never reach filepath.Join / os.RemoveAll (S-14): anyone able to
// write sambagrouppolicies/status could otherwise traverse out of Policies/. gpo.ValidGUID enforces the
// strict {UPPER-HEX} shape, which has no path separators.
func (r *GPOReconciler) sysvolDir(guid string) (string, error) {
	if !gpo.ValidGUID(guid) {
		return "", fmt.Errorf("refusing filesystem path for malformed GPO GUID %q", guid)
	}
	return filepath.Join(samba.StateDir, "sysvol", r.Zone, "Policies", guid), nil
}

func (r *GPOReconciler) applyGPO(ctx context.Context, p *sambav1.SambaGroupPolicy) error {
	display := p.Spec.DisplayName
	if display == "" {
		display = p.Name
	}
	// 1. Create the GPO once (groupPolicyContainer + SYSVOL skeleton) — or ADOPT an existing one.
	if p.Status.GUID == "" {
		if p.Spec.AdoptGUID != "" {
			// Take over an existing GPC (one surfaced in status.unmanagedGPOs) instead of creating a duplicate:
			// seed status from it, then the steps below reconcile it to this CR (displayName, content, links,
			// version). The CR becomes the source of truth for that GPC.
			guid := strings.ToUpper(p.Spec.AdoptGUID)
			ver, err := r.adoptGPC(ctx, guid)
			if err != nil {
				return err
			}
			p.Status.GUID, p.Status.DN, p.Status.Version = guid, gpo.GPCDN(guid, r.BaseDN), ver
			// Seed the per-class content hashes from the adopted GPO's EXISTING Registry.pol. A CR that then
			// declares the same content (a console "reprise" from unmanagedGPODetails) matches these and does
			// NOT spuriously bump the version counters; genuinely different content still bumps. Round-trip is
			// byte-stable, so decode→encode of the existing files equals what reconcileContent would render.
			if mh, uh, herr := classHashes([]byte(r.decodedPolicyJSON(guid)), nil, nil); herr == nil {
				p.Status.MachineContentHash, p.Status.UserContentHash = mh, uh
			}
		} else {
			guid, err := gpo.NewGUID()
			if err != nil {
				return err
			}
			if err := r.LDB.Add(ctx, gpo.AddLDIF(guid, display, r.BaseDN, r.realm(), gpo.Version(0, 0))); err != nil {
				return err
			}
			// The GPC (LDAP) is replicated by DRS; SYSVOL files are materialized per DC below (ensureLocalGPT).
			p.Status.GUID, p.Status.DN, p.Status.Version = guid, gpo.GPCDN(guid, r.BaseDN), 0
		}
	}
	guid := p.Status.GUID

	// Conservative adoption (gpo-ou-findings): a GPO brought under management with spec.adoptGUID must not be
	// clobbered. Until the CR explicitly declares a field, the operator takes OWNERSHIP only and leaves the
	// adopted GPO's existing state in place — its content (spec.registry absent → keep the Registry.pol), its
	// links (spec.links absent → keep them) and its name (spec.displayName absent → keep it). Declaring any of
	// these hands that aspect back to the CR as usual. A freshly created GPO has nothing to preserve, so these
	// are no-ops. nil vs empty matters: `links: []` is "no links", an omitted links is "don't touch".
	preserveContent, preserveLinks, preserveName := adoptionPreserves(p)

	// Expose what adoption is PRESERVING, so a console can "reprise" it later without loss: once adopted, the
	// GPO leaves SambaDomain.status.unmanagedGPODetails, so its kept content/links would otherwise be invisible
	// (editing it blind would overwrite the unseen values). Set only while actually preserving; cleared as soon
	// as the CR declares the field (it then owns it).
	if preserveContent {
		p.Status.PreservedRegistry = r.decodedPolicyJSON(guid)
	} else {
		p.Status.PreservedRegistry = ""
	}
	if preserveLinks {
		if links, lerr := r.currentLinks(ctx, guid); lerr == nil {
			p.Status.PreservedLinks = links
		}
	} else {
		p.Status.PreservedLinks = nil
	}

	// 2. Enforce the display name — read-compare-write (Q-10), so a steady GPO does not re-write (and
	// re-replicate) displayName on every resync.
	if !preserveName {
		gpcDN := gpo.GPCDN(guid, r.BaseDN)
		dnEs, err := r.LDB.Search(ctx, gpcDN, "base", "(objectClass=*)", "displayName")
		if err != nil {
			return err
		}
		if len(dnEs) == 0 || dnEs[0].First("displayName") != display {
			if err := r.LDB.Modify(ctx, directory.NewModify(gpcDN,
				directory.Change{Op: "replace", Attr: "displayName", Values: []string{display}})); err != nil {
				return err
			}
		}
	}

	// 3-4. Content: Registry.pol, per-class version, Registry CSE, SYSVOL GPT files. Skipped entirely for an
	// adopted GPO whose CR has not declared spec.registry — its existing content is preserved, not overwritten.
	if !preserveContent {
		if err := r.reconcileContent(ctx, p, guid); err != nil {
			return err
		}
	}

	// 5. Links: enforce the declared set — unless an adopted CR leaves spec.links unset, in which case the
	// GPO's existing links are kept (ownership-only adoption).
	if preserveLinks {
		return nil
	}
	return r.enforceLinks(ctx, p, guid)
}

// adoptionPreserves reports which aspects of a GPO adopted via spec.adoptGUID are kept untouched because the
// CR has not declared them (ownership-only adoption, gpo-ou-findings). A non-adopted GPO preserves nothing.
// nil vs empty is deliberate: an omitted spec.links preserves existing links, while `links: []` is an explicit
// "no links" and is enforced. Likewise spec.registry (a pointer) nil preserves content; set takes it over.
func adoptionPreserves(p *sambav1.SambaGroupPolicy) (content, links, name bool) {
	if p.Spec.AdoptGUID == "" {
		return false, false, false
	}
	// SecurityOptions, like Registry, is declared content: setting it hands content back to the CR (so an
	// adopted GPO's content is reconciled, not preserved).
	return p.Spec.Registry == nil && p.Spec.SecurityOptions == nil, p.Spec.Links == nil, p.Spec.DisplayName == ""
}

// reconcileContent renders the Registry.pol from the CR's registry source, bumps the per-class version,
// registers the Registry client-side extension and materializes the SYSVOL GPT files. Split out of applyGPO so
// conservative adoption can skip it and leave an adopted GPO's content untouched until the CR declares one.
func (r *GPOReconciler) reconcileContent(ctx context.Context, p *sambav1.SambaGroupPolicy, guid string) error {
	passthrough, err := r.registryContent(ctx, p)
	if err != nil {
		return err
	}
	// Surface any registry keys of the RAW passthrough that write OUTSIDE the managed Policy hives: those
	// "tattoo" (survive the GPO's removal) and belong in typed security fields, not raw GPO writes
	// (gpo-ou-findings #4). Reported as a condition, never blocked. Computed on the passthrough ONLY: the
	// typed spec.securityOptions below also write outside \Policies\, but those are managed-with-revert, not
	// an unmanaged tattoo to warn about.
	if tk, terr := tattooingKeys(passthrough); terr == nil {
		setTattooCondition(p, tk)
		p.Status.TattooingKeys = tk // machine-readable list for a console (alongside the condition)
	}
	// Merge the typed Security Options (NTLM / SMB signing) into the rendered content. They are written as
	// explicit Machine values so the admin un-tattoos by setting a non-hardened value, not by removal (#4).
	raw, err := mergeSecurityOptions(passthrough, p.Spec.SecurityOptions)
	if err != nil {
		return err
	}
	// Version lives in the GPC (LDAP, replicated). versionNumber packs two counters: the computer version in
	// the low 16 bits and the user version in the high 16 bits. Bump only the half-word whose class CONTENT
	// actually changed — hash each class's rendered Registry.pol separately. A computer-only edit must not
	// re-increment the user counter (gpo-ou-findings #5), and a USER GPO whose user counter stays 0 is
	// silently ignored by Windows; per-class hashing gets both right. The empty hash "" means the class
	// carries no settings, so a class that is absent and stays absent never bumps.
	// Group Policy Preferences (drive maps, local groups, … per MS-GPPREF) the agent authors into SYSVOL,
	// rendered deterministically so hashes are stable (no version churn). Each type's content is
	// folded into its class hash below (drive maps = user, local groups = machine), so a preferences change
	// bumps the right version counter.
	prefs, perr := r.renderPreferences(ctx, p, guid)
	if perr != nil {
		return perr
	}
	machinePref, userPref := concatPref(prefs)
	machineHash, userHash, cerr := classHashes(raw, machinePref, userPref)
	if cerr != nil {
		return cerr
	}
	userChanged := userHash != p.Status.UserContentHash
	machineChanged := machineHash != p.Status.MachineContentHash
	if userChanged || machineChanged {
		cur := uint32(p.Status.Version)
		userVer, machineVer := uint16(cur>>16), uint16(cur&0xffff)
		if machineChanged {
			machineVer++
		}
		if userChanged {
			userVer++
		}
		v := gpo.Version(userVer, machineVer)
		if err := r.LDB.Modify(ctx, gpo.SetVersionLDIF(guid, r.BaseDN, v)); err != nil {
			return err
		}
		p.Status.Version = int64(v)
		p.Status.MachineContentHash, p.Status.UserContentHash = machineHash, userHash
		p.Status.ContentHash = hashBytes(raw)
	}

	// Register the client-side extensions on the GPC (gPC{Machine,User}ExtensionNames) so Windows actually
	// processes the content: the Registry CSE for Registry.pol, plus each preference type's CSE (Drive Maps on
	// user, Local Groups on machine, …). Without it the content is silently ignored. Idempotent
	// read-compare-write, merging (never replacing) so an adopted GPO's other CSEs survive.
	if err := r.setExtensionNames(ctx, guid, raw, prefs); err != nil {
		return err
	}

	// Materialize the GPT files in the PDC's SYSVOL. The whole GPO reconcile is gated on isDirectoryWriter (the
	// PDC emulator holder) at the top of Reconcile, so this runs only on the authoritative DC — the replicas
	// get the GPT files (and their directory ACLs) from the PDC through sysvolsync, so no DC serves the GPC
	// without its files and there is no race with a replica's pull (Q-09). Idempotent: writes only when stale.
	return r.ensureLocalGPT(ctx, guid, uint32(p.Status.Version), raw, prefs)
}

// classHashes returns the hash of each class's full client-delivered content — the rendered Registry.pol PLUS
// the rendered Preferences XML of that class (drive maps are user, local groups are machine) — or "" when the
// class carries nothing. Hashing per class means the version counter tracks exactly what each half of the GPO
// delivers, so a computer-only change leaves the user counter untouched (gpo-ou-findings #5), and a
// preferences-only change still bumps the right counter. "" for an empty class keeps an absent-and-staying-
// absent class from ever bumping.
func classHashes(raw, machinePref, userPref []byte) (machine, user string, err error) {
	var entries []gpo.Entry
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err = json.Unmarshal(raw, &entries); err != nil {
			return "", "", err
		}
	}
	hashClass := func(class string, pref []byte) (string, error) {
		has := len(pref) > 0
		for _, e := range entries {
			if e.InClass(class) {
				has = true
				break
			}
		}
		if !has {
			return "", nil
		}
		b, err := gpo.EncodeRegistryPol(entries, class)
		if err != nil {
			return "", err
		}
		return hashBytes(slices.Concat(b, pref)), nil
	}
	if machine, err = hashClass("MACHINE", machinePref); err != nil {
		return "", "", err
	}
	if user, err = hashClass("USER", userPref); err != nil {
		return "", "", err
	}
	return machine, user, nil
}

// concatPref concatenates rendered preference content per class, in a deterministic (RelPath-sorted) order,
// for folding into classHashes.
func concatPref(prefs []RenderedPreference) (machine, user []byte) {
	sorted := append([]RenderedPreference(nil), prefs...)
	slices.SortFunc(sorted, func(a, b RenderedPreference) int { return strings.Compare(a.RelPath, b.RelPath) })
	for _, p := range sorted {
		if p.Class == "machine" {
			machine = append(machine, p.Content...)
		} else {
			user = append(user, p.Content...)
		}
	}
	return machine, user
}

// classesPresent reports whether the GPO's registry entries carry MACHINE and/or USER settings. It is the
// single source for both the versionNumber half-word bump and the gPC{Machine,User}ExtensionNames.
func classesPresent(raw []byte) (machine, user bool, err error) {
	var entries []gpo.Entry
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err = json.Unmarshal(raw, &entries); err != nil {
			return false, false, err
		}
	}
	for _, e := range entries {
		if e.InClass("MACHINE") {
			machine = true
		}
		if e.InClass("USER") {
			user = true
		}
	}
	return machine, user, nil
}

// setExtensionNames ensures the Registry client-side extension is registered on gPC{Machine,User}ExtensionNames
// for whichever classes carry registry settings (and removed for classes that do not), so Windows invokes the
// Registry CSE on the Registry.pol. It MERGES (adds/removes only the Registry CSE) rather than replacing, so an
// adopted GPO's other CSEs — Drive Maps and the like — keep applying. Read-compare-write: writes only on drift.
func (r *GPOReconciler) setExtensionNames(ctx context.Context, guid string, raw []byte, prefs []RenderedPreference) error {
	machine, user, err := classesPresent(raw)
	if err != nil {
		return err
	}
	present := map[string]bool{"gPCMachineExtensionNames": machine, "gPCUserExtensionNames": user}
	// Preference CSEs wanted per attribute (CSE GUID -> inner group), from the rendered set.
	prefCSE := map[string]map[string]string{
		"gPCMachineExtensionNames": {},
		"gPCUserExtensionNames":    {},
	}
	for _, pf := range prefs {
		prefCSE[pf.CSEAttr][pf.CSEGUID] = pf.CSEGroup
	}
	// Every preference CSE this engine manages, per attribute — so we add the wanted ones and DROP ours when
	// absent, while leaving foreign CSEs (adopted GPOs) untouched. Types that can be either machine- or
	// user-scope appear under both attributes. (This is the GPP Registry CSE registryCSEGUID {B087BE9D...};
	// the Administrative Templates registry.pol CSE handled by mergeRegistryCSE below is a different GUID.)
	bothScope := []string{
		registryCSEGUID, shortcutsCSEGUID, envCSEGUID, filesCSEGUID, foldersCSEGUID, iniCSEGUID, printersCSEGUID,
		schedTasksCSEGUID, netSharesCSEGUID, devicesCSEGUID, dataSourcesCSEGUID,
		regionalCSEGUID, startMenuCSEGUID, folderOptCSEGUID, powerCSEGUID, netOptCSEGUID,
	}
	managedCSE := map[string][]string{
		"gPCUserExtensionNames":    append([]string{driveMapsCSEGUID}, bothScope...),
		"gPCMachineExtensionNames": append([]string{localGroupsCSEGUID, servicesCSEGUID}, bothScope...),
	}
	dn := gpo.GPCDN(guid, r.BaseDN)
	es, err := r.LDB.Search(ctx, dn, "base", "(objectClass=*)", "gPCMachineExtensionNames", "gPCUserExtensionNames")
	if err != nil {
		return err
	}
	var cur directory.Entry
	if len(es) > 0 {
		cur = es[0]
	}
	for attr, want := range present {
		w := mergeRegistryCSE(cur.First(attr), want)
		for _, cse := range managedCSE[attr] {
			grp, ok := prefCSE[attr][cse]
			w = mergeCSE(w, cse, grp, ok)
		}
		if strings.EqualFold(cur.First(attr), w) {
			continue
		}
		ch := directory.Change{Op: "replace", Attr: attr}
		if w != "" {
			ch.Values = []string{w}
		}
		if err := r.LDB.Modify(ctx, directory.NewModify(dn, ch)); err != nil {
			if w == "" {
				continue // clearing an attribute that is not set is already the desired state
			}
			return err
		}
	}
	return nil
}

// mergeRegistryCSE adds (wantRegistry) or removes the Registry CSE group to/from a gPC*ExtensionNames value,
// preserving every other CSE group. Thin wrapper over mergeCSE.
func mergeRegistryCSE(cur string, wantRegistry bool) string {
	return mergeCSE(cur, registryCSE, strings.Trim(gpo.RegistryExtensionNames, "[]"), wantRegistry)
}

// mergeCSE adds (want) or removes ONE CSE group (keyed by its upper-cased CSE GUID) to/from a
// gPC*ExtensionNames value, preserving every OTHER CSE group — so the Registry and Drive Maps CSEs, plus any
// foreign CSE on an adopted GPO, coexist. Returns the groups wrapped and sorted by CSE GUID (MS-GPOL order).
func mergeCSE(cur, cseUpper, group string, want bool) string {
	groups := map[string]string{} // CSE GUID (upper) -> full inner group "{CSE}{tool}..."
	for g := range strings.SplitSeq(cur, "][") {
		g = strings.Trim(g, "[]")
		end := strings.Index(g, "}")
		if !strings.HasPrefix(g, "{") || end < 0 {
			continue
		}
		groups[strings.ToUpper(g[:end+1])] = g
	}
	if want {
		groups[strings.ToUpper(cseUpper)] = group
	} else {
		delete(groups, strings.ToUpper(cseUpper))
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString("[" + groups[k] + "]")
	}
	return b.String()
}

// ensureLocalGPT writes the GPO's GPT.INI and Registry.pol files into this DC's SYSVOL when they are absent
// or stale, then fixes the ACLs. It is idempotent and derives everything from the declarative CR, so every
// DC keeps its own SYSVOL consistent without a file-replication transport.
func (r *GPOReconciler) ensureLocalGPT(ctx context.Context, guid string, version uint32, raw []byte, prefs []RenderedPreference) error {
	dir, err := r.sysvolDir(guid)
	if err != nil {
		return err
	}
	var entries []gpo.Entry
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return fmt.Errorf("registry policy JSON: %w", err)
		}
	}
	wantIni := gpo.GPTIni(version)
	classes := []struct{ name, dir string }{{"MACHINE", "Machine"}, {"USER", "User"}}
	pols := make(map[string][]byte, len(classes))
	changed := false
	if cur, _ := os.ReadFile(filepath.Join(dir, "GPT.INI")); string(cur) != wantIni {
		changed = true
	}
	for _, c := range classes {
		pol, err := gpo.EncodeRegistryPol(entries, c.name)
		if err != nil {
			return err
		}
		pols[c.dir] = pol
		if cur, _ := os.ReadFile(filepath.Join(dir, c.dir, "Registry.pol")); !bytes.Equal(cur, pol) {
			changed = true
		}
	}
	// Preference XML files: write those the CR produces, remove any managed path it no longer does.
	want := make(map[string][]byte, len(prefs))
	for _, pf := range prefs {
		want[pf.RelPath] = pf.Content
	}
	for _, rel := range managedPreferencePaths {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		content, present := want[rel]
		if curX, rerr := os.ReadFile(path); rerr == nil {
			if !present || !bytes.Equal(curX, content) {
				changed = true
			}
		} else if present {
			changed = true
		}
	}
	if !changed {
		return nil // local SYSVOL already matches the current GPO
	}
	for _, c := range classes {
		if err := os.MkdirAll(filepath.Join(dir, c.dir), 0o755); err != nil {
			return err
		}
		if err := atomicWriteFile(filepath.Join(dir, c.dir, "Registry.pol"), pols[c.dir], 0o644); err != nil {
			return err
		}
	}
	for _, rel := range managedPreferencePaths {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if content, present := want[rel]; present {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			if err := atomicWriteFile(path, content, 0o644); err != nil {
				return err
			}
		} else if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := atomicWriteFile(filepath.Join(dir, "GPT.INI"), []byte(wantIni), 0o644); err != nil {
		return err
	}
	return r.sysvolReset(ctx)
}

// atomicWriteFile writes content to path atomically: it writes a temp file in the same directory and renames
// it over the target. A reader on SYSVOL (e.g. the GPMC report generator over SMB) therefore always sees the
// complete old or new file, never a half-written one — a truncate-in-place write let GPMC catch a partial
// FolderOptions.xml during a re-render and fail its report with a NullReferenceException.
func atomicWriteFile(path string, content []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".gpp-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once renamed; cleans up on any error path
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func (r *GPOReconciler) realm() string {
	// Reconstruct the realm from the zone (BaseDN would also work); Zone is the lower-case realm.
	return strings.ToUpper(r.Zone)
}

func (r *GPOReconciler) registryContent(ctx context.Context, p *sambav1.SambaGroupPolicy) ([]byte, error) {
	if p.Spec.Registry == nil {
		return nil, nil
	}
	cm := &corev1.ConfigMap{}
	key := types.NamespacedName{Namespace: r.Namespace, Name: p.Spec.Registry.ConfigMapRef.Name}
	if err := r.Client.Get(ctx, key, cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, notReady(fmt.Sprintf("config map %s not found", key.Name))
		}
		return nil, err
	}
	k := p.Spec.Registry.Key
	if k == "" {
		k = "policy.json"
	}
	data, ok := cm.Data[k]
	if !ok {
		return nil, notReady(fmt.Sprintf("key %s missing in config map %s", k, key.Name))
	}
	return []byte(data), nil
}

// renderPreferences reads the Preferences model ConfigMap and renders every GPP type present into its
// SYSVOL file + CSE descriptor (Drive Maps, Local Groups, …). A missing ConfigMap/key or an
// invalid model surfaces as notReady rather than a hard error.
func (r *GPOReconciler) renderPreferences(ctx context.Context, p *sambav1.SambaGroupPolicy, guid string) ([]RenderedPreference, error) {
	if p.Spec.Preferences == nil {
		return nil, nil
	}
	cm := &corev1.ConfigMap{}
	key := types.NamespacedName{Namespace: r.Namespace, Name: p.Spec.Preferences.ConfigMapRef.Name}
	if err := r.Client.Get(ctx, key, cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, notReady(fmt.Sprintf("config map %s not found", key.Name))
		}
		return nil, err
	}
	k := p.Spec.Preferences.Key
	if k == "" {
		k = "preferences.json"
	}
	data, ok := cm.Data[k]
	if !ok {
		return nil, notReady(fmt.Sprintf("key %s missing in config map %s", k, key.Name))
	}
	prefs, perr := ParsePreferences([]byte(data))
	if perr != nil {
		return nil, notReady(perr.Error())
	}
	// Resolve domain-principal names to SIDs (ILT group filters, Local Users and Groups targets/members):
	// the Windows CSEs need the SID to resolve a principal reliably; name-only fails silently.
	ResolveSIDs(prefs, func(name string) string { return r.resolvePrincipalSID(ctx, name) })
	rendered, rerr := RenderPreferences(guid, prefs)
	if rerr != nil {
		return nil, notReady(rerr.Error())
	}
	return rendered, nil
}

// resolvePrincipalSID looks up the objectSid of a domain principal referenced by name (accepts a bare
// sAMAccountName, "DOM\name" NetBIOS, or "name@realm" UPN). Returns the SID string (ldbsearch renders
// objectSid in S-1-… form) or "" when it cannot be resolved. Used to fill GPP SIDs (ILT filters, local
// group targets/members) so name-only input works.
func (r *GPOReconciler) resolvePrincipalSID(ctx context.Context, name string) string {
	s := name
	if i := strings.LastIndexAny(s, `\/`); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, "@"); i >= 0 {
		s = s[:i]
	}
	if s = strings.TrimSpace(s); s == "" {
		return ""
	}
	es, err := r.LDB.Search(ctx, r.BaseDN, "sub", "(sAMAccountName="+directory.EscapeFilter(s)+")", "objectSid")
	if err != nil || len(es) == 0 {
		return ""
	}
	return es[0].First("objectSid")
}

func (r *GPOReconciler) enforceLinks(ctx context.Context, p *sambav1.SambaGroupPolicy, guid string) error {
	want, err := r.desiredLinks(ctx, p)
	if err != nil {
		return err
	}
	// Compare against the LIVE links in the directory, not p.Status.Links (Q-10): a link removed by hand in
	// AD must be re-created, and the status alone would not notice it was gone.
	cur, err := r.currentLinks(ctx, guid)
	if err != nil {
		return err
	}
	for _, dn := range want {
		if !containsFold(cur, dn) {
			if err := r.setlink(ctx, dn, guid, true); err != nil {
				return err
			}
		}
	}
	for _, dn := range cur {
		if !containsFold(want, dn) {
			if err := r.setlink(ctx, dn, guid, false); err != nil {
				return err
			}
		}
	}
	p.Status.Links = want
	return nil
}

// managedPolicyPrefixes are the registry key roots Windows treats as managed Group Policy: values written
// there are removed when the GPO stops applying. A Registry.pol entry whose key is anywhere else "tattoos" —
// it survives the GPO's removal (gpo-ou-findings #4). Lower-case, for case-insensitive matching.
var managedPolicyPrefixes = []string{
	`software\policies\`,
	`software\microsoft\windows\currentversion\policies\`,
}

// tattooingKeys returns, sorted and deduplicated, the registry keys in a policy.json that write OUTSIDE the
// managed Policy hives and so persist after the GPO is unlinked. Empty when every key is a managed-policy key.
func tattooingKeys(raw []byte) ([]string, error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var entries []gpo.Entry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var keys []string
	for _, e := range entries {
		k := strings.ToLower(strings.TrimPrefix(e.Key, `\`))
		managed := false
		for _, p := range managedPolicyPrefixes {
			if strings.HasPrefix(k, p) {
				managed = true
				break
			}
		}
		// Registry keys are case-insensitive on Windows: dedup on the lower-cased key (k) so the same key in
		// two casings (SYSTEM\... vs System\...) reports once, keeping the first casing seen for display.
		if !managed && !seen[k] {
			seen[k] = true
			keys = append(keys, e.Key)
		}
	}
	slices.Sort(keys)
	return keys, nil
}

// setTattooCondition records, on the SambaGroupPolicy, whether it writes registry keys that tattoo (#4).
func setTattooCondition(p *sambav1.SambaGroupPolicy, keys []string) {
	cond := metav1.Condition{Type: "RegistryTattoo", ObservedGeneration: p.Generation}
	if len(keys) == 0 {
		cond.Status, cond.Reason = metav1.ConditionFalse, "AllManaged"
		cond.Message = "every registry key is under a managed Policy hive (removed when the GPO is unlinked)"
	} else {
		cond.Status, cond.Reason = metav1.ConditionTrue, "TattooingKeys"
		cond.Message = fmt.Sprintf("%d registry key(s) write outside the managed Policy hives and will NOT revert when this GPO is unlinked (%s); prefer typed security fields",
			len(keys), strings.Join(keys, ", "))
	}
	meta.SetStatusCondition(&p.Status.Conditions, cond)
}

// adoptGPC checks that the group policy container to adopt exists and returns its current versionNumber, so
// the operator takes it over in place (continuing its version) rather than creating a duplicate. It errors
// (not-ready, retryable) when no such GPC exists — so adoptGUID pointing at a typo'd/absent GUID is visible.
func (r *GPOReconciler) adoptGPC(ctx context.Context, guid string) (int64, error) {
	es, err := r.LDB.Search(ctx, gpo.GPCDN(guid, r.BaseDN), "base", "(objectClass=groupPolicyContainer)", "versionNumber")
	if err != nil {
		return 0, err
	}
	if len(es) == 0 {
		return 0, notReady(fmt.Sprintf("adoptGUID %s: no groupPolicyContainer to adopt", guid))
	}
	ver, _ := strconv.ParseInt(es[0].First("versionNumber"), 10, 64)
	return ver, nil
}

// GPOScanReport carries the GPOs present in the directory that no SambaGroupPolicy owns, from the PDC
// holder's agent up to the operator status (gpo-ou-findings #3). Same shape as NTAuthReport.
type GPOScanReport struct {
	mu        sync.Mutex
	unmanaged []string
	details   []sambav1.UnmanagedGPO
}

func (r *GPOScanReport) set(u []string, d []sambav1.UnmanagedGPO) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unmanaged = u
	r.details = d
}

func (r *GPOScanReport) Get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.unmanaged...)
}

func (r *GPOScanReport) GetDetails() []sambav1.UnmanagedGPO {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sambav1.UnmanagedGPO(nil), r.details...)
}

// defaultGPOs are the two built-in GPOs every AD domain ships with: never flagged as unmanaged drift.
var defaultGPOs = map[string]bool{
	"{31B2F340-016D-11D2-945F-00C04FB984F9}": true, // Default Domain Policy
	"{6AC1786C-016F-11D2-945F-00C04FB984F9}": true, // Default Domain Controllers Policy
}

// GPOScanReconciler surfaces, domain-wide, the group policy containers owned by no SambaGroupPolicy — a GPO
// created out of band (by hand, by another tool, or left from Detached) that cnds would otherwise never
// see, yet which still applies to clients (gpo-ou-findings #3). Reports only; it never deletes a foreign GPO.
// Reconciles the SambaDomain (so it runs with or without any SambaGroupPolicy) on the PDC holder alone.
type GPOScanReconciler struct{ *Env }

func (r *GPOScanReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	d := &sambav1.SambaDomain{}
	if err := r.Client.Get(ctx, req.NamespacedName, d); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if d.Name != r.Domain || !r.isDirectoryWriter(ctx) {
		return ctrl.Result{}, nil // one authoritative source: the PDC holder
	}
	unmanaged, details, err := r.scanUnmanagedGPOs(ctx)
	if err != nil {
		return ctrl.Result{RequeueAfter: 15 * time.Second}, nil // transient read: retry, keep the last report
	}
	r.GPOScan.set(unmanaged, details)
	return ctrl.Result{RequeueAfter: r.Resync}, nil
}

// scanUnmanagedGPOs lists every groupPolicyContainer under CN=Policies and returns those owned by no
// SambaGroupPolicy of this domain (excluding the two built-in default GPOs): a sorted "displayName {GUID}"
// summary, and per-GPO details (links, decoded Registry.pol, non-Registry CSEs) for lossless adoption.
func (r *GPOScanReconciler) scanUnmanagedGPOs(ctx context.Context) ([]string, []sambav1.UnmanagedGPO, error) {
	list := &sambav1.SambaGroupPolicyList{}
	if err := r.Client.List(ctx, list, client.InNamespace(r.Namespace)); err != nil {
		return nil, nil, err
	}
	managed := map[string]bool{}
	for i := range list.Items {
		p := &list.Items[i]
		if !r.mine(p.Spec.DomainRef) {
			continue
		}
		if g := strings.ToUpper(p.Status.GUID); g != "" {
			managed[g] = true // what a live CR owns; a transiently-unready CR still counts via its last GUID
		}
	}
	es, err := r.LDB.Search(ctx, "CN=Policies,CN=System,"+r.BaseDN, "one", "(objectClass=groupPolicyContainer)",
		"cn", "displayName", "gPCMachineExtensionNames", "gPCUserExtensionNames")
	if err != nil {
		return nil, nil, err
	}
	gr := &GPOReconciler{r.Env} // reuse currentLinks/sysvolDir on the same directory
	var details []sambav1.UnmanagedGPO
	for _, e := range es {
		guid := strings.ToUpper(e.First("cn"))
		if guid == "" || defaultGPOs[guid] || managed[guid] {
			continue
		}
		det := sambav1.UnmanagedGPO{GUID: e.First("cn"), DisplayName: e.First("displayName")}
		if links, lerr := gr.currentLinks(ctx, e.First("cn")); lerr == nil {
			det.Links = links
		}
		det.Registry = gr.decodedPolicyJSON(e.First("cn"))
		det.OtherExtensions = otherCSEs(e.First("gPCMachineExtensionNames") + e.First("gPCUserExtensionNames"))
		details = append(details, det)
	}
	return filterUnmanagedGPOs(es, managed), details, nil
}

// registryCSE is the Registry client-side extension GUID — the only CSE cnds reproduces. Any other CSE on
// an unmanaged GPO (preferences, scripts, security settings) is reported as NOT imported by adoption.
const registryCSE = "{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"

// otherCSEs parses gPC{Machine,User}ExtensionNames ("[{CSE}{tool}...][{CSE}{tool}...]") and returns, sorted and
// deduplicated, the first (CSE) GUID of each group except the Registry CSE.
func otherCSEs(ext string) []string {
	seen := map[string]bool{}
	var out []string
	for grp := range strings.SplitSeq(ext, "][") {
		grp = strings.Trim(grp, "[]")
		end := strings.Index(grp, "}")
		if !strings.HasPrefix(grp, "{") || end < 0 {
			continue
		}
		cse := strings.ToUpper(grp[:end+1])
		// Skip the Registry CSE (reproduced by cnds) and the all-zero placeholder Windows emits.
		if cse == registryCSE || cse == "{00000000-0000-0000-0000-000000000000}" || seen[cse] {
			continue
		}
		seen[cse] = true
		out = append(out, cse)
	}
	slices.Sort(out)
	return out
}

// decodedPolicyJSON reads a GPO's on-disk Registry.pol (Machine + User) and returns it as policy.json — the
// shape SambaGroupPolicy.spec.registry takes — so an unmanaged GPO's settings can be imported without loss.
// Empty when the GPO has no registry content or its files are unreadable.
func (r *GPOReconciler) decodedPolicyJSON(guid string) string {
	dir, err := r.sysvolDir(guid)
	if err != nil {
		return ""
	}
	var entries []gpo.Entry
	for _, c := range []struct{ sub, class string }{{"Machine", "MACHINE"}, {"User", "USER"}} {
		var b []byte
		// cnds writes "Registry.pol"; samba-tool/Windows may write lowercase "registry.pol".
		for _, name := range []string{"Registry.pol", "registry.pol"} {
			if data, rerr := os.ReadFile(filepath.Join(dir, c.sub, name)); rerr == nil {
				b = data
				break
			}
		}
		if len(b) == 0 {
			continue
		}
		es, derr := gpo.DecodeRegistryPol(b)
		if derr != nil {
			continue
		}
		for i := range es {
			es[i].Class = c.class
			entries = append(entries, es[i])
		}
	}
	if len(entries) == 0 {
		return ""
	}
	out, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return ""
	}
	return string(out)
}

// filterUnmanagedGPOs returns, sorted, the GPCs owned by neither a SambaGroupPolicy (managed) nor the built-in
// defaults, each as "displayName {GUID}". Pure, so the drift logic is unit-tested without a cluster.
func filterUnmanagedGPOs(es []directory.Entry, managed map[string]bool) []string {
	var unmanaged []string
	for _, e := range es {
		guid := strings.ToUpper(e.First("cn"))
		if guid == "" || defaultGPOs[guid] || managed[guid] {
			continue
		}
		name := e.First("displayName")
		if name == "" {
			name = e.First("cn")
		}
		unmanaged = append(unmanaged, fmt.Sprintf("%s %s", name, e.First("cn")))
	}
	slices.Sort(unmanaged)
	return unmanaged
}

// currentLinks returns the DNs of the containers that actually link this GPO in the directory, by scanning
// gPLink attributes for a reference to the GPC (cn={GUID},...). This is the live truth enforceLinks
// reconciles against, so a hand-made change in AD (a removed or an added link) is repaired (Q-10).
func (r *GPOReconciler) currentLinks(ctx context.Context, guid string) ([]string, error) {
	es, err := r.LDB.Search(ctx, r.BaseDN, "sub", "(gPLink=*)", "gPLink")
	if err != nil {
		return nil, err
	}
	needle := strings.ToUpper("CN=" + guid) // gPLink entries are [LDAP://cn={GUID},cn=policies,...;flags]
	var out []string
	for _, e := range es {
		if strings.Contains(strings.ToUpper(e.First("gPLink")), needle) {
			out = append(out, e.DN)
		}
	}
	return out, nil
}

func (r *GPOReconciler) desiredLinks(ctx context.Context, p *sambav1.SambaGroupPolicy) ([]string, error) {
	var out []string
	for _, l := range p.Spec.Links {
		switch {
		case l.DomainRoot:
			out = append(out, r.BaseDN)
		case l.RootOU:
			root, err := r.RootDN(ctx)
			if err != nil {
				return nil, err
			}
			out = append(out, root)
		case l.OURef != nil:
			ou := &sambav1.SambaOrganizationalUnit{}
			if err := r.Client.Get(ctx, types.NamespacedName{Namespace: r.Namespace, Name: l.OURef.Name}, ou); err != nil {
				return nil, notReady(fmt.Sprintf("organizational unit %s: %v", l.OURef.Name, err))
			}
			if ou.Status.DN == "" || !meta.IsStatusConditionTrue(ou.Status.Conditions, "Ready") {
				return nil, notReady(fmt.Sprintf("organizational unit %s is not ready", l.OURef.Name))
			}
			out = append(out, ou.Status.DN)
		default:
			return nil, fmt.Errorf("a link must set ouRef, domainRoot or rootOU")
		}
	}
	return out, nil
}

func (r *GPOReconciler) setlink(ctx context.Context, containerDN, guid string, add bool) error {
	cmd := "setlink"
	if !add {
		cmd = "dellink"
	}
	out, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "gpo", cmd, containerDN, guid, "-H", r.LDB.URL)
	if err != nil {
		// dellink is idempotent: the desired end state (this GPO not linked to the container) is already
		// reached if either the link is gone ("No GPO") or the container itself is gone ("No such object" /
		// "No such Base DN"). The latter is the finalizer-loop case: when an OU is deleted in the same pass as
		// a GPO linked to it, the OU DN no longer resolves, dellink errors, and the GPO finalizer would retry
		// forever (gpo-ou-findings #1). A missing container has nothing to unlink, so treat it as success.
		if !add && (strings.Contains(out+stderr, "No GPO") || strings.Contains(out+stderr, "No such")) {
			return nil
		}
		return fmt.Errorf("gpo %s %s: %w: %s", cmd, containerDN, err, firstLine(stderr))
	}
	return nil
}

// sysvolReset re-derives the whole SYSVOL ACL set from the directory. It runs only on the PDC (the GPO
// reconcile is PDC-gated) and only when ensureLocalGPT actually wrote files (a GPO content change), not on
// every resync — so it is not per-reconcile churn (Q-09). In Managed mode SYSVOL ACLs are operator-derived,
// so re-deriving them overwrites nothing an admin set by hand (that concern is Detached-only, which has no
// agent to run this). The replicas then receive the refreshed ACLs — directories included — via sysvolsync.
func (r *GPOReconciler) sysvolReset(ctx context.Context) error {
	if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "ntacl", "sysvolreset"); err != nil {
		return fmt.Errorf("sysvolreset: %w: %s", err, firstLine(stderr))
	}
	return nil
}

func (r *GPOReconciler) finalizeGPO(ctx context.Context, p *sambav1.SambaGroupPolicy) (bool, error) {
	return r.finalize(ctx, p, p.Spec.DeletionPolicy, func() error {
		if p.Status.GUID == "" {
			return nil
		}
		for _, dn := range p.Status.Links {
			if err := r.setlink(ctx, dn, p.Status.GUID, false); err != nil {
				return err
			}
		}
		// The groupPolicyContainer has CN=User and CN=Machine children: delete them before the GPC.
		gpc := gpo.GPCDN(p.Status.GUID, r.BaseDN)
		for _, child := range []string{"CN=User," + gpc, "CN=Machine," + gpc} {
			if err := r.LDB.Delete(ctx, child); err != nil {
				return err
			}
		}
		if err := r.LDB.Delete(ctx, gpc); err != nil {
			return err
		}
		dir, err := r.sysvolDir(p.Status.GUID)
		if err != nil {
			return err
		}
		return os.RemoveAll(dir)
	})
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func hashBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:16]
}

func containsFold(list []string, dn string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, dn) })
}
