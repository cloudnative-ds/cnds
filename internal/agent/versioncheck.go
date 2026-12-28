package agent

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
)

// leadingVersion returns the leading dotted-numeric part of a Samba version string, dropping any vendor suffix
// ("4.21.3-SerNet-Debian-..." -> "4.21.3").
func leadingVersion(s string) string {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "Version "))
	i := 0
	for i < len(s) && (s[i] == '.' || (s[i] >= '0' && s[i] <= '9')) {
		i++
	}
	return s[:i]
}

// parseSambaVersion parses a Samba version into (major, release, patch). Samba AD numbers releases as 4.YY.Z,
// where YY is the ~6-monthly release train (the de-facto major for upgrade purposes) and Z the patch.
func parseSambaVersion(s string) (major, release, patch int, ok bool) {
	parts := strings.Split(leadingVersion(s), ".")
	if len(parts) < 2 {
		return 0, 0, 0, false
	}
	var err error
	if major, err = strconv.Atoi(parts[0]); err != nil {
		return 0, 0, 0, false
	}
	if release, err = strconv.Atoi(parts[1]); err != nil {
		return 0, 0, 0, false
	}
	if len(parts) >= 3 {
		patch, _ = strconv.Atoi(parts[2]) // patch is advisory; a missing/garbled patch is treated as 0
	}
	return major, release, patch, true
}

// versionUpgradeAllowed reports whether starting the target Samba binary on a database last run by current is
// allowed WITHOUT an override. Policy, matching upstream guidance (SambaWiki: upgrade one release at a time,
// never downgrade the database):
//   - same version, a patch bump, or exactly +1 release: allowed (the normal rolling upgrade) ;
//   - a downgrade (lower release, or lower major): refused — Samba databases are not backward-compatible ;
//   - a jump of two or more releases, or any major bump: refused — step through releases, or add a DC on the
//     target version and demote the old one.
//
// When either version cannot be parsed it returns allowed=true: the guard never blocks what it cannot measure.
func versionUpgradeAllowed(current, target string) (bool, string) {
	cMaj, cRel, _, ok1 := parseSambaVersion(current)
	tMaj, tRel, _, ok2 := parseSambaVersion(target)
	if !ok1 || !ok2 {
		return true, ""
	}
	if tMaj < cMaj || (tMaj == cMaj && tRel < cRel) {
		return false, fmt.Sprintf("downgrade refused: volume last ran Samba %s, binary is %s (Samba databases are not backward-compatible)", current, target)
	}
	if tMaj > cMaj {
		return false, fmt.Sprintf("major version jump refused: %s -> %s (add a DC on the target version and demote the old one)", current, target)
	}
	if tRel-cRel >= 2 {
		return false, fmt.Sprintf("version skip refused: %s -> %s (upgrade one release at a time, e.g. %d.%d then onward; or add a DC on the target version and demote the old one)", current, target, cMaj, cRel+1)
	}
	return true, ""
}

// gateVersionUpgrade is the in-pod guard that runs before Samba starts (and before it would irreversibly
// migrate the database). It compares the running binary to the version this volume last ran, recorded in a
// marker on the PVC, and refuses a version skip or downgrade unless the operator set the allow-version-skip
// annotation (passed as AllowVersionSkipEnv). It is a no-op on a bootstrap order (provision/join/restore): the
// database is (re)created or handled at this version, so there is nothing to compare — the marker is recorded.
// It never blocks when it cannot measure a version (missing marker, unparseable versions).
func (a *Agent) gateVersionUpgrade(order bool, binaryVersion string) error {
	if strings.TrimSpace(binaryVersion) == "" {
		return nil // could not read `samba --version`; do not block
	}
	record := func() {
		if err := a.FS.MkdirAll(MarkerDir); err != nil {
			log.Printf("cnds-agent: could not create marker dir: %v", err)
			return
		}
		if err := a.FS.WriteFile(VersionMarkerFile, []byte(binaryVersion+"\n"), 0o644); err != nil {
			log.Printf("cnds-agent: could not record Samba version: %v", err)
		}
	}
	if order {
		record() // provision/join/restore: DB created/handled at this version
		return nil
	}
	raw, err := a.FS.ReadFile(VersionMarkerFile)
	if err != nil {
		// No marker yet (fresh volume, or an operator that predates the guard): we cannot compare, so record
		// the current version and proceed — the guard becomes effective from the next upgrade.
		log.Printf("cnds-agent: no recorded Samba version on this volume; recording %s (upgrade guard active from next start)", binaryVersion)
		record()
		return nil
	}
	current := strings.TrimSpace(string(raw))
	if current == binaryVersion {
		return nil // plain restart, same version
	}
	allowed, reason := versionUpgradeAllowed(current, binaryVersion)
	if allowed {
		record()
		return nil
	}
	if os.Getenv(AllowVersionSkipEnv) == "true" {
		log.Printf("cnds-agent: Samba version check overridden by allow-version-skip annotation: %s", reason)
		record()
		return nil
	}
	return fmt.Errorf("%s — after reading the release notes, set annotation %s=true on the SambaDomain to force it", reason, "cnds.dev/allow-version-skip")
}
