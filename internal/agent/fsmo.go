package agent

import (
	"context"
	"strings"
	"time"

	"github.com/cloudnative-ds/cnds/internal/directory"
)

// FSMORoleShort maps a `samba-tool fsmo show` role label to the operator's short role name. It covers the
// five classic FSMO roles plus Samba's two DNS roles (all seven are movable, and the eviction path already
// seizes all seven). It is the canonical set of placeable roles.
var FSMORoleShort = map[string]string{
	"SchemaMasterRole":         "schema",
	"DomainNamingMasterRole":   "naming",
	"PdcEmulationMasterRole":   "pdc",
	"RidAllocationMasterRole":  "rid",
	"InfrastructureMasterRole": "infrastructure",
	"DomainDnsZonesMasterRole": "domaindns",
	"ForestDnsZonesMasterRole": "forestdns",
}

// FSMORoleValid reports whether s is one of the placeable FSMO role short names.
func FSMORoleValid(s string) bool {
	for _, v := range FSMORoleShort {
		if v == s {
			return true
		}
	}
	return false
}

// monitorFSMO refreshes the FSMO roles this DC owns in the agent status. `samba-tool fsmo show` is
// read-only, so polling it does not bump the directory USN (unlike `drs showrepl`), and it must keep
// running because ownership changes as roles are transferred (placement) or seized (eviction).
func (a *Agent) monitorFSMO(ctx context.Context, b Bootstrap) {
	for ctx.Err() == nil {
		if owned, err := a.ownedFSMORoles(ctx, b.HostName); err == nil {
			a.update(func(s *Status) { s.FSMORoles = owned })
		}
		if holders, err := a.fsmoHolders(ctx); err == nil {
			a.update(func(s *Status) { s.FSMOHolders = holders })
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// ownedFSMORoles returns the short names of the roles whose owner server is this DC (its server CN equals
// the DC's short host name, case-insensitively — the same match sysvol sync uses to find the PDC). It is
// derived from fsmoHolders, so it uses the in-process LDAP fast-path when available.
func (a *Agent) ownedFSMORoles(ctx context.Context, self string) ([]string, error) {
	holders, err := a.fsmoHolders(ctx)
	if err != nil {
		return nil, err
	}
	var owned []string
	for role, server := range holders {
		if strings.EqualFold(server, self) {
			owned = append(owned, role)
		}
	}
	return owned, nil
}

// fsmoHolders returns each placeable role (short name) -> the NetBIOS CN of its owning server — whoever that
// is, including a server this DC does not know as a peer (a migration source still holding roles).
//
// It reads the directory IN-PROCESS over the local ldapi socket (directory.LDAPI.FSMOMap), which replaces
// a `samba-tool fsmo show` fork (~2.3s, Python interpreter + DB open) with a ~14ms LDAP query on a
// persistent connection. That matters: monitorFSMO polls this every 30s per DC, and several reconcilers
// also call it; a fork per call under reconcile churn starved the daemon's LDAP workers (and thus the KDC
// and DRS replication), which stalled multi-DC joins. The LDAP path is one bounded connection, no fork.
// If the socket is not serving yet (e.g. the daemon is still starting during provisioning), it falls back
// to the samba-tool parse so behaviour is never worse than before.
func (a *Agent) fsmoHolders(ctx context.Context) (map[string]string, error) {
	if m, err := directory.SharedLDAPI(samLDBPath).FSMOMap(); err == nil && len(m) > 0 {
		return m, nil
	}
	return a.fsmoHoldersSambaTool(ctx)
}

// fsmoHoldersSambaTool is the fallback: parse `samba-tool fsmo show` text. The owning server is the CN right
// after the "NTDS Settings" component of the fSMORoleOwner DN.
func (a *Agent) fsmoHoldersSambaTool(ctx context.Context) (map[string]string, error) {
	out, _, err := a.Runner.Run(ctx, "", "samba-tool", "fsmo", "show", "-H", samLDBPath)
	if err != nil {
		return nil, err
	}
	holders := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		label, dn, ok := strings.Cut(line, " owner:")
		if !ok {
			continue
		}
		short, ok := FSMORoleShort[strings.TrimSpace(label)]
		if !ok {
			continue
		}
		parts := strings.Split(strings.TrimSpace(dn), ",")
		if len(parts) >= 2 {
			holders[short] = strings.TrimPrefix(parts[1], "CN=")
		}
	}
	return holders, nil
}
