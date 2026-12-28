package samba

import (
	"bufio"
	"strings"
)

// functionalLevelRank orders AD functional levels from oldest to newest. Empty/unknown ranks 0.
var functionalLevelRank = map[string]int{
	"2000": 1, "2003": 2, "2008": 3, "2008_R2": 4, "2012": 5, "2012_R2": 6, "2016": 7,
}

// FLRank is the ordering rank of a functional level (0 for empty or unknown), for comparing levels.
func FLRank(level string) int { return functionalLevelRank[level] }

// behaviorVersionFL maps an msDS-Behavior-Version value — the numeric functional level stored on the domain
// NC root — to its enum string. It lets the agent read a joined forest's level offline from sam.ldb (before
// samba can run `domain level show`), so it can pin `ad dc functional level` to match: a DC refuses to start
// when its configured level is below the domain's.
var behaviorVersionFL = map[string]string{
	"0": "2000", "2": "2003", "3": "2008", "4": "2008_R2", "5": "2012", "6": "2012_R2", "7": "2016",
}

// FLFromBehaviorVersion returns the functional-level enum string for an msDS-Behavior-Version value, or empty
// for an unknown value.
func FLFromBehaviorVersion(v string) string { return behaviorVersionFL[strings.TrimSpace(v)] }

// FLProvisionable reports whether `samba-tool domain provision --function-level` accepts the level. It skips
// 2012/2012_R2, which are reachable only by raising an existing domain.
func FLProvisionable(level string) bool {
	switch level {
	case "2000", "2003", "2008", "2008_R2", "2016":
		return true
	}
	return false
}

// FLProvisionTarget is the level to provision at when aiming for target: target itself when provisionable,
// else 2008_R2 (the domain is then raised to target by the schema master).
func FLProvisionTarget(target string) string {
	if FLProvisionable(target) {
		return target
	}
	return "2008_R2"
}

// ParseDomainLevels reads `samba-tool domain level show` output and returns the domain functional level and
// the lowest DC functional level as enum strings ("2008_R2", "2012_R2", "2016"…). Either is empty if absent.
func ParseDomainLevels(out string) (domain, lowestDC string) {
	s := bufio.NewScanner(strings.NewReader(out))
	for s.Scan() {
		line := s.Text()
		_, after, ok := strings.Cut(line, "(Windows)")
		if !ok {
			continue
		}
		val := strings.ReplaceAll(strings.TrimSpace(after), " ", "_")
		switch {
		case strings.Contains(line, "Domain function level"):
			domain = val
		case strings.Contains(line, "Lowest function level"):
			lowestDC = val
		}
	}
	return domain, lowestDC
}
