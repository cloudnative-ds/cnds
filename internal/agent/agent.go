// Package agent is the cnds agent that runs inside every DC pod (CNPG instance-manager pattern).
// It is injected by an init container from the operator image, so the DC image only needs Samba.
//
// The agent bootstraps the volume (provision) only when the pod carries the bootstrap order set by the
// operator AND the volume is empty, then runs samba and serves a read-only status API. The operator
// never execs into the DC and never reads AD credentials.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/agent/directoryctl"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

// Paths and environment shared with the pod built by the operator.
const (
	StatusPort   = 9100
	StatusPath   = "/status"
	MetricsPath  = "/metrics"       // per-DC Prometheus metrics, served by the in-pod agent on StatusPort
	BootstrapEnv = "CNDS_BOOTSTRAP" // "provision" on the first pod of a domain, absent afterwards
	// AllowVersionSkipEnv, set to "true" by the operator from the SambaDomain allow-version-skip annotation,
	// lets the upgrade guard proceed with a Samba version jump it would otherwise block (see versioncheck.go).
	AllowVersionSkipEnv = "CNDS_ALLOW_VERSION_SKIP"
	BootstrapFile       = samba.ConfigDir + "/bootstrap.json"
	PasswordFile        = "/etc/cnds/bootstrap/password"
	MarkerDir           = samba.StateDir + "/.cnds"
	MarkerFile          = MarkerDir + "/provisioned"
	// VersionMarkerFile records, on the PVC, the Samba version that last successfully ran on this volume. The
	// upgrade guard compares it to the running binary before starting Samba, to refuse a version skip or a
	// downgrade (which would irreversibly migrate the database). See versioncheck.go.
	VersionMarkerFile = MarkerDir + "/samba-version"
	// inProgressFile marks a provisioning started by the agent itself: only such a partial volume may be wiped.
	inProgressFile = MarkerDir + "/provisioning"
	// RestoredMarkerFile records, persistently on the PVC, that this volume came from a restore. A restore
	// converges to one LIVE DC, but a fast restore leaves the backup's original DC as a ghost nTDSDSA, so
	// DCCount reports >1 and the DNS-locator write (apex NS included) would be skipped — on bind9 named then
	// rejects the zone and crash-loops. ensureLocatorDNS treats this marker as "sole/authoritative" so the
	// apex+locator is written regardless of the ghost. Status.ProvisionedBy is not enough: it is not restored
	// on a StartExisting recreate, whereas this marker survives.
	RestoredMarkerFile = MarkerDir + "/restored"
)

// Phases reported in Status.Phase.
const (
	PhaseWaitingForBootstrap = "WaitingForBootstrap" // empty volume, no bootstrap order: never provision
	PhaseProvisioning        = "Provisioning"
	PhaseStarting            = "Starting"
	PhaseRunning             = "Running"
	PhaseFailed              = "Failed"
)

// Status is the read-only view the operator gets of a DC. It holds no secret.
type Status struct {
	Phase         string `json:"phase"`
	Provisioned   bool   `json:"provisioned"`
	DomainSID     string `json:"domainSID,omitempty"`
	ProvisionedBy string `json:"provisionedBy,omitempty"` // "this-pod" when this pod provisioned the volume
	SambaRunning  bool   `json:"sambaRunning"`
	SambaVersion  string `json:"sambaVersion,omitempty"`
	// DNSBackend reports the DNS server this DC runs: "bind9" when the BIND9_DLZ backend is active, empty for
	// Samba's internal DNS.
	DNSBackend string `json:"dnsBackend,omitempty"`
	// DomainFunctionalLevel is the domain's current AD functional level, read from the live directory. The
	// operator compares it to spec.functionalLevel to drive (and report) a raise.
	DomainFunctionalLevel string `json:"domainFunctionalLevel,omitempty"`
	// DNSHealthy is true when this DC's own records resolve the way clients need: its A answers with its
	// registered address and the realm's _ldap._tcp SRV names it. Checked by result (a query), so it catches
	// a failed update AND one that wrote the wrong address. DNSError explains a sustained failure; it stays
	// empty during the grace period after start (samba_dnsupdate is periodic).
	DNSHealthy   bool      `json:"dnsHealthy,omitempty"`
	DNSError     string    `json:"dnsError,omitempty"`
	AgentVersion string    `json:"agentVersion,omitempty"`
	Error        string    `json:"error,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	UpdatedAt    time.Time `json:"updatedAt"`
	// DirectorySyncs counts the reconcile loops of directory resources (Managed domains only).
	DirectorySyncs int64  `json:"directorySyncs,omitempty"`
	DirectoryError string `json:"directoryError,omitempty"`
	// ReplicationHealthy is true when the DC's DRS replication has no failures (trivially true for a single
	// DC with no partners). The operator gates a joined DC's readiness on it so a freshly joined DC is not
	// announced ready before it has converged (V6).
	ReplicationHealthy bool   `json:"replicationHealthy,omitempty"`
	ReplicationError   string `json:"replicationError,omitempty"`
	// FSMORoles are the short names of the FSMO roles this DC currently owns, read from the live directory
	// (not assumed). The operator mirrors them into the per-DC status and the pod's fsmo.cnds.dev/<role>
	// labels (V6 declarative placement).
	FSMORoles []string `json:"fsmoRoles,omitempty"`
	// FSMOHolders maps each FSMO role (short name) to the NetBIOS CN of the server that owns it in the live
	// directory — including a server the operator does NOT manage (a migration source still holding roles).
	// It lets the operator name a stuck role's foreign holder in the FSMORolesConverged=TransferBlocked
	// message (status.rolesInFlight only carries managed DCs, so an unmanaged holder is otherwise nameless).
	FSMOHolders map[string]string `json:"fsmoHolders,omitempty"`
	// JoinInfra* report the dedicated join infrastructure (S-08), set only by the PDC holder (the single
	// directory writer). JoinInfraReady is true when the machines OU, the join account, its ACL and the
	// <domain>-join Secret are all present; it falls back to false if any disappears (the agent self-heals,
	// but the operator must not create a file-server pod against an absent Secret). JoinAccountPath is the
	// createcomputer path the agent actually built (reported, not recomputed by the operator — avoids the
	// kind of DN mismatch that first put the account under CN=Users).
	// UnmanagedNTAuth are the thumbprints of NTAuth certificates owned by no SambaTrustedCA (trusted but
	// unmanaged — added by hand or left from Detached). Reported by the PDC holder; the operator surfaces them
	// as one condition on the SambaDomain (S-10/point-3). They are never deleted automatically.
	UnmanagedNTAuth []string `json:"unmanagedNTAuth,omitempty"`
	// UnmanagedGPOs are the group policies present in the directory but owned by no SambaGroupPolicy (created
	// out of band, or left from Detached). Reported by the PDC holder; the operator surfaces them as one
	// condition on the SambaDomain (gpo-ou-findings #3). They are never deleted automatically. Format
	// "displayName {GUID}".
	UnmanagedGPOs []string `json:"unmanagedGPOs,omitempty"`
	// UnmanagedGPODetails carries, per unmanaged GPO, its links + decoded Registry.pol + non-Registry CSEs, so
	// a console can import it losslessly (gpo-ou-findings #3). Reported by the PDC holder.
	UnmanagedGPODetails []sambav1.UnmanagedGPO `json:"unmanagedGPODetails,omitempty"`
	// AdminPasswordExpiry is the Administrator account's password expiry as an AD filetime (0 = never or
	// unknown), reported by the PDC holder. A generated Administrator password is set never-expire; when it
	// is admin-provided the operator only warns before this date, leaving the admin's policy intact.
	AdminPasswordExpiry int64  `json:"adminPasswordExpiry,omitempty"`
	JoinInfraReady      bool   `json:"joinInfraReady,omitempty"`
	JoinAccountPath     string `json:"joinAccountPath,omitempty"`
	JoinInfraError      string `json:"joinInfraError,omitempty"`
	// Shares served by a file server member.
	Shares []string `json:"shares,omitempty"`
	// AppliedConfigHash is the hash of the smb.conf + shares.json the file server member currently has live.
	// The operator compares it to the desired config hash to confirm a hot-reload took effect (ConfigApplied).
	AppliedConfigHash string `json:"appliedConfigHash,omitempty"`
}

// Bootstrap holds the provisioning parameters written by the operator into the DC ConfigMap.
type Bootstrap struct {
	Realm     string   `json:"realm"`
	Workgroup string   `json:"workgroup"`
	HostName  string   `json:"hostName"`
	HostIP    string   `json:"hostIP"`
	Options   []string `json:"options"`
	PKINIT    bool     `json:"pkinit,omitempty"`
	// PKINITEKUChecking is the MIT KDC pkinit_eku_checking value (none|scLogin|kpClientAuth). Empty = none.
	PKINITEKUChecking string `json:"pkinitEKUChecking,omitempty"`
	// PKINITCRLURLs are the client-cert (logon) issuer CRL endpoints the agent fetches periodically to keep the
	// local crl.pem fresh for the KDC's pkinit_revoke, so a revocation takes effect without a DC restart
	// (Heimdal reloads the CRL on file change). Empty = no periodic refresh (revocation then needs a restart).
	PKINITCRLURLs []string `json:"pkinitCRLURLs,omitempty"`
	// FunctionalLevel, when set, provisions the fresh domain at that AD functional level
	// (samba-tool domain provision --function-level). Empty = samba-tool's default.
	FunctionalLevel string `json:"functionalLevel,omitempty"`
	// MachineAccountQuota, when set, is written to ms-DS-MachineAccountQuota right after a fresh provision
	// (S-08/S-01). nil leaves samba-tool's default (10); a value of 0 forbids per-user machine joins.
	MachineAccountQuota *int32 `json:"machineAccountQuota,omitempty"`
	// ReadOnly joins this pod as a Read-Only Domain Controller (RODC) instead of a writable DC. Set by the
	// SambaDomainRO controller for an edge replica of a remote domain: the join credentials come from the
	// mounted join Secret (JoinUserFile/JoinPassFile) rather than the local admin Secret, and the DC image
	// carries the join.py patch so the RODC's filtered replication binds over Kerberos (ntlm auth = disabled).
	ReadOnly bool `json:"readOnly,omitempty"`
	// Seed is the address of the DC this pod joins (an existing DC of our domain, or a DC of the external
	// domain). The join pins its krb5 KDC to it (see joinKrb5Conf): a join targets a known DC, so it must not
	// rely on SRV discovery, which also adds a _kerberos._udp KDC that kinit then contacts over UDP — and UDP
	// to a DC's LoadBalancer Service is an unreliable in-cluster black hole that hangs the join at kinit.
	Seed string `json:"seed,omitempty"`
	// Site, when set, joins this DC into the named Active Directory site (`samba-tool domain join --site`), so
	// it is reachable through the per-site DC-Locator records. Ignored at provision: the first DC always
	// lands in Default-First-Site-Name.
	Site string `json:"site,omitempty"`
	// DNSBackend selects the DC's DNS server: "" or "internal" (Samba's built-in) or "bind9" (BIND9 + the
	// Samba DLZ module). bind9 adds per-zone conditional forwarding (ConditionalForwarders), needed to resolve
	// a trusted forest without a loop. When bind9, the agent runs `samba_upgradedns --dns-backend=BIND9_DLZ`,
	// serves the AD zone from named, and Samba runs with `server services = -dns`.
	DNSBackend string `json:"dnsBackend,omitempty"`
	// ConditionalForwarders forward specific zones to specific servers (bind9 backend only). Each resolves one
	// foreign realm (a trusted forest's DCs) without affecting the global Forwarders — no loop.
	ConditionalForwarders []ConditionalForwarder `json:"conditionalForwarders,omitempty"`
	// Forwarders are the global DNS forwarders (every query outside the AD zone and the conditional zones).
	// For the bind9 backend they populate named.conf `forwarders`; for the internal backend they are carried
	// in smb.conf instead (see samba.Config). Empty means no global upstream.
	Forwarders []string `json:"forwarders,omitempty"`
}

// ConditionalForwarder forwards one DNS zone to specific servers (bind9 backend). Mirrors
// sambav1.ConditionalForwarder, kept here so the agent does not import the API package.
type ConditionalForwarder struct {
	Zone    string   `json:"zone"`
	Servers []string `json:"servers"`
}

// joinKrb5Conf builds the krb5.conf a join uses to obtain its ticket. When the seed DC is known (always, for
// a join) it pins the KDC to it over TCP and disables SRV discovery: dns_lookup_kdc would otherwise add a
// _kerberos._udp KDC that kinit contacts over UDP, and UDP to the DC's LoadBalancer Service is an unreliable
// in-cluster black hole (the datagram is accepted, no reply returns), which hangs the join at the first
// kinit. TCP to the same Service is reliable, and udp_preference_limit=0 keeps the pinned entry on TCP. An
// empty seed falls back to SRV discovery (only DC 0 has no seed, and it provisions rather than joins).
func joinKrb5Conf(realm, seed string) string {
	const base = "[libdefaults]\n default_realm = %s\n dns_lookup_realm = false\n rdns = false\n udp_preference_limit = 0\n"
	if seed == "" {
		return fmt.Sprintf(base+" dns_lookup_kdc = true\n", realm)
	}
	return fmt.Sprintf(base+" dns_lookup_kdc = false\n[realms]\n %s = {\n  kdc = %s\n }\n", realm, realm, seed)
}

// joinKinitTimeout bounds the join's kinit so a silent/unresponsive KDC yields a retryable failure instead
// of a permanent wedge (see agent.join). Far above a healthy kinit (sub-second), short enough to retry.
const joinKinitTimeout = 45 * time.Second

// joinDomainTimeout bounds `samba-tool domain join`. It must be generous for real DRS replication, which
// replicates the whole schema/config/domain NCs and can be SLOW when the DC-to-DC path goes through an
// L2/MetalLB LoadBalancer VIP (a timeout too short loops: the retry restarts the full replication and never
// finishes within the budget). Default 20 min; override with CNDS_JOIN_TIMEOUT (a Go duration, e.g. "30m").
func joinDomainTimeout() time.Duration {
	if v := os.Getenv("CNDS_JOIN_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return 20 * time.Minute
}

// Runner runs a program. Faked in unit tests.
type Runner interface {
	Run(ctx context.Context, stdin string, name string, args ...string) (stdout, stderr string, err error)
}

// Agent holds the state of the DC as seen from inside the pod.
type Agent struct {
	Runner  Runner
	Version string
	FS      FS

	mu            sync.Mutex
	status        Status
	syncs         atomic.Int64
	namedMu       sync.Mutex                 // guards namedProc (the live bind9 process, for SIGHUP reloads)
	namedProc     *os.Process                // current named process when the bind9 backend runs; nil otherwise
	joinInfra     directoryctl.JoinReport    // join-infra readiness reported by directoryctl (S-08)
	ntAuthOrphans directoryctl.NTAuthReport  // unmanaged NTAuth entries reported by directoryctl (S-10/point-3)
	gpoOrphans    directoryctl.GPOScanReport // unmanaged GPOs reported by directoryctl (gpo-ou-findings #3)
	adminExpiry   atomic.Int64               // Administrator password expiry (AD filetime) reported by directoryctl
}

// FS abstracts the few file operations of the agent, for tests.
type FS interface {
	ReadFile(string) ([]byte, error)
	WriteFile(string, []byte, os.FileMode) error
	Exists(string) bool
	MkdirAll(string) error
	RemoveAll(string) error
	Rename(string, string) error
	ReadDir(string) ([]string, error)
}

type osFS struct{}

func (osFS) ReadFile(p string) ([]byte, error)                 { return os.ReadFile(p) }
func (osFS) WriteFile(p string, b []byte, m os.FileMode) error { return os.WriteFile(p, b, m) } // #nosec G703 -- agent FS wrapper; path is operator-derived, not attacker-controlled
func (osFS) Exists(p string) bool                              { _, err := os.Stat(p); return err == nil }
func (osFS) MkdirAll(p string) error                           { return os.MkdirAll(p, 0o755) }
func (osFS) RemoveAll(p string) error                          { return os.RemoveAll(p) }
func (osFS) Rename(a, b string) error                          { return os.Rename(a, b) } // #nosec G703 -- agent FS wrapper; paths operator-derived
func (osFS) ReadDir(p string) ([]string, error) {
	es, err := os.ReadDir(p)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(es))
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names, nil
}

// OSFS is the real filesystem.
var OSFS FS = osFS{}

func (a *Agent) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.status
	st.DirectorySyncs = a.syncs.Load()
	st.JoinInfraReady, st.JoinAccountPath, st.JoinInfraError = a.joinInfra.Get()
	st.UnmanagedNTAuth = a.ntAuthOrphans.Get()
	st.UnmanagedGPOs = a.gpoOrphans.Get()
	st.UnmanagedGPODetails = a.gpoOrphans.GetDetails()
	st.AdminPasswordExpiry = a.adminExpiry.Load()
	return st
}

func (a *Agent) update(f func(*Status)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(&a.status)
	a.status.AgentVersion = a.Version
	a.status.UpdatedAt = time.Now().UTC()
}

// Decision is what the agent must do with the volume at startup.
type Decision int

const (
	StartExisting    Decision = iota // volume holds a domain: start samba
	Provision                        // empty volume and bootstrap order: provision then start
	WaitForever                      // empty volume without order: never provision (DataLoss is the operator's call)
	WipeAndProvision                 // partial volume left by our own failed provisioning, order present
	Refuse                           // non-empty volume without marker that we did not create: never touch
)

// Decide applies the single-provisioning rules (spec §5.1, §5.6). It is a pure function.
func Decide(markerPresent, volumeHasDomainFiles, ownPartialProvisioning, bootstrapOrder bool) Decision {
	switch {
	case markerPresent:
		return StartExisting
	case ownPartialProvisioning && bootstrapOrder:
		return WipeAndProvision
	case volumeHasDomainFiles:
		return Refuse
	case bootstrapOrder:
		return Provision
	default:
		return WaitForever
	}
}

// Prepare inspects the volume and provisions it when allowed. It returns true when samba may start.
func (a *Agent) Prepare(ctx context.Context, bootstrapOrder bool) (bool, error) {
	fs := a.FS
	if err := fs.MkdirAll(MarkerDir); err != nil {
		return false, err
	}
	for _, d := range []string{samba.StateDir + "/etc", samba.StateDir + "/private"} {
		if err := fs.MkdirAll(d); err != nil {
			return false, err
		}
	}
	marker := fs.Exists(MarkerFile)
	hasDomain := fs.Exists(samba.StateDir + "/private/sam.ldb")
	partial := fs.Exists(inProgressFile)
	switch Decide(marker, hasDomain, partial, bootstrapOrder) {
	case StartExisting:
		// A secondary DC can resume from a Retained volume that is STALE: its machine account was removed from the
		// directory (the set was scaled down — demoting it — then scaled back up onto the same PVC). Starting the
		// old database would bring up a machine account the domain no longer knows — every Kerberos bind fails
		// INVALID_CREDENTIALS and the DC is a silent zombie. We must re-join fresh in that case.
		//
		// But a "join" order alone does NOT prove the volume is stale: a whole-domain hibernation resume also
		// clears the operator's provisioned bookkeeping, so EVERY secondary gets order=join at resume even though
		// its account is perfectly intact. So we confirm against the directory itself (`net ads testjoin`) and
		// only wipe on a DEFINITIVE credentials rejection; an intact account (hibernation resume) or a transient
		// error (a peer not reachable yet) keeps the normal StartExisting path. The provision root never carries a
		// "join" order, so it is never considered here.
		if os.Getenv(BootstrapEnv) == "join" && a.machineAccountRejected(ctx) {
			a.update(func(s *Status) {
				s.Phase, s.Reason = PhaseProvisioning, "stale volume for a DC the domain no longer knows; re-joining fresh"
			})
			for _, d := range []string{"private", "etc", "sysvol", "state", "lock", "cache"} {
				if err := fs.RemoveAll(filepath.Join(samba.StateDir, d)); err != nil {
					return false, err
				}
			}
			_ = fs.MkdirAll(samba.StateDir + "/etc")
			_ = fs.MkdirAll(samba.StateDir + "/private")
			_ = fs.RemoveAll(MarkerFile)
			return a.join(ctx)
		}
		sid, err := fs.ReadFile(MarkerFile)
		if err != nil {
			return false, err
		}
		a.update(func(s *Status) {
			s.Provisioned, s.DomainSID, s.Phase = true, strings.TrimSpace(string(sid)), PhaseStarting
		})
		return true, nil
	case WaitForever:
		a.update(func(s *Status) {
			s.Phase, s.Reason = PhaseWaitingForBootstrap, "volume is empty and this pod has no bootstrap order"
		})
		return false, nil
	case Refuse:
		err := errors.New("volume holds Samba data without cnds marker; refusing to touch it")
		a.update(func(s *Status) { s.Phase, s.Error = PhaseFailed, err.Error() })
		return false, err
	case WipeAndProvision:
		for _, d := range []string{"private", "etc", "sysvol", "state", "lock", "cache"} {
			if err := fs.RemoveAll(filepath.Join(samba.StateDir, d)); err != nil {
				return false, err
			}
		}
		_ = fs.MkdirAll(samba.StateDir + "/etc")
		_ = fs.MkdirAll(samba.StateDir + "/private")
	}
	switch os.Getenv(BootstrapEnv) {
	case "restore":
		return a.restore(ctx)
	case "join":
		return a.join(ctx)
	}
	return a.provision(ctx)
}

// machineAccountRejected reports whether this DC's stored machine credentials are DEFINITIVELY rejected by the
// domain — i.e. its account was removed, leaving an orphaned volume. It runs `net ads testjoin` with the
// volume's own smb.conf and returns true only on an unambiguous invalid-credentials result. An intact account
// (a whole-domain hibernation resume) or a transient/connectivity error (a peer not reachable yet) returns
// false, so a momentary blip never triggers a destructive re-join and a healthy resume keeps StartExisting.
func (a *Agent) machineAccountRejected(ctx context.Context) bool {
	conf := samba.StateDir + "/etc/smb.conf"
	if !a.FS.Exists(conf) {
		return false
	}
	out, serr, err := a.Runner.Run(ctx, "", "net", "-s", conf, "ads", "testjoin", "-P")
	if err == nil {
		return false // "Join is OK": the account is intact
	}
	msg := strings.ToUpper(out + " " + serr)
	return strings.Contains(msg, "INVALID") && strings.Contains(msg, "CREDENTIAL")
}

// join adds this pod as an additional DC of an existing domain (V6 multi-DC). It authenticates to a live DC
// (reachable through the pod's DNS, which the operator points at an existing DC) as Administrator, using the
// password mounted from the admin Secret — the credential never leaves the pod. The joined
// DC shares the domain SID; its A record is corrected from the pod IP to the Service address by
// `dns update command = samba_dnsupdate --current-ip=<service>` in smb.conf at startup.
func (a *Agent) join(ctx context.Context) (bool, error) {
	fs := a.FS
	a.update(func(s *Status) {
		s.Phase, s.Error, s.Reason = PhaseProvisioning, "", "joining domain as an additional DC"
	})
	raw, err := fs.ReadFile(BootstrapFile)
	if err != nil {
		return false, a.fail("bootstrap parameters", err)
	}
	var b Bootstrap
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, a.fail("bootstrap parameters", err)
	}
	// Credentials, auto-detected by what is mounted: an EXTERNAL-domain join — an RODC edge (SambaDomainRO)
	// or joining an existing forest to migrate it — mounts a join Secret (JoinUserFile/JoinPassFile); a
	// writable DC of our own managed domain uses the local Administrator Secret (PasswordFile). The presence
	// of the join Secret selects the source, so the same join() serves all three. b.ReadOnly only sets the
	// role (RODC vs DC), independently of where the credentials come from.
	joinUser, pw, credReason := "Administrator", "", "AdminSecretMissing"
	if jp, jerr := fs.ReadFile(JoinPassFile); jerr == nil && strings.TrimSpace(string(jp)) != "" {
		pw, credReason = strings.TrimRight(string(jp), "\r\n"), "JoinSecretMissing"
		if ub, uerr := fs.ReadFile(JoinUserFile); uerr == nil && strings.TrimSpace(string(ub)) != "" {
			joinUser = strings.TrimSpace(string(ub))
		}
	} else {
		pwb, _ := fs.ReadFile(PasswordFile)
		pw = strings.TrimRight(string(pwb), "\r\n")
	}
	if pw == "" {
		a.update(func(s *Status) {
			s.Phase, s.Reason, s.Error = PhaseFailed, credReason, "join password not mounted (secret or key missing)"
		})
		return false, errors.New("join password missing")
	}
	if err := fs.WriteFile(inProgressFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		return false, err
	}
	_ = fs.RemoveAll(samba.StateDir + "/etc/smb.conf") // join writes its own; the operator config replaces it after
	// The DC (hardened profile) blocks NTLM, and `samba-tool domain join` would otherwise bind over NTLM
	// (LDAP error 49, data 418). Obtain a Kerberos ticket first and join with it (same pattern as the member
	// join). linkSystemConfig has pointed /etc/krb5.conf at this file.
	if err := fs.WriteFile(samba.StateDir+"/private/krb5.conf", []byte(joinKrb5Conf(b.Realm, b.Seed)), 0o644); err != nil {
		return false, a.fail("krb5 config", err)
	}
	ccache := samba.StateDir + "/.cnds/join.ccache"
	_ = os.Setenv("KRB5CCNAME", ccache)
	defer destroyJoinTicket(ccache) // S-08: never leave the join TGT on the volume after the join
	// Bound the kinit: the KDC can be briefly unresponsive (a DC restart, replication catch-up), and a kinit
	// with no deadline then blocks forever on an established-but-silent TCP connection — Prepare never returns,
	// so the 10s retry loop never fires and the join wedges permanently. A deadline turns that into a failed
	// attempt the loop retries, which succeeds once the KDC answers again. 45s is far above a healthy kinit.
	kctx, kcancel := context.WithTimeout(ctx, joinKinitTimeout)
	kinit := exec.CommandContext(kctx, "kinit", joinUser+"@"+b.Realm)
	kinit.Stdin = strings.NewReader(pw + "\n")
	kout, kerr := kinit.CombinedOutput()
	timedOut := kctx.Err() == context.DeadlineExceeded
	kcancel()
	if kerr != nil {
		if timedOut {
			kerr = errors.New("timed out waiting for the KDC to reply; will retry")
		}
		return false, a.fail("kinit "+joinUser, fmt.Errorf("%w: %s", kerr, redact(lastLines(string(kout), 2), pw)))
	}
	role := "DC"
	if b.ReadOnly {
		role = "RODC" // read-only replica; the image's join.py patch makes its filtered replication use Kerberos
	}
	args := []string{"domain", "join", b.Realm, role, "--use-krb5-ccache=" + ccache, "--use-kerberos=required",
		"--dns-backend=SAMBA_INTERNAL", "--option=acl_xattr:security_acl_name = user.NTACL"}
	if b.Site != "" {
		args = append(args, "--site="+b.Site)
	}
	for _, o := range b.Options {
		args = append(args, "--option="+o)
	}
	// Match this DC's advertised functional level to the forest it is joining. samba-tool defaults the join to
	// 2008_R2; when the existing forest is above that, a Windows source rejects the new DC's NTDS Settings add
	// (DsAddEntry -> WERR_DS_INCOMPATIBLE_VERSION -- a DC's level may not sit below its domain's). spec
	// .functionalLevel wins when set; otherwise read the forest's own level from the seed DC and match it, so a
	// takeover needs no manual level. A Samba source is lenient and accepts the 2008_R2 default, which is why
	// Samba-to-Samba joins never needed this; Windows enforces it. A failed read leaves the default untouched.
	fl := b.FunctionalLevel
	if fl == "" {
		fl = a.remoteDomainFL(ctx, b.Seed)
	}
	if samba.FLRank(fl) > samba.FLRank("2008_R2") {
		args = append(args, "--option=ad dc functional level="+fl)
	}
	// Bound the join too: its DRS replication legitimately takes a while, but a TGS request to a stalled KDC
	// mid-join can hang it the same way. A generous deadline lets a real join finish yet still unwedges a stuck
	// one so the loop retries.
	jctx, jcancel := context.WithTimeout(ctx, joinDomainTimeout())
	defer jcancel()
	if _, stderr, err := a.Runner.Run(jctx, "", "samba-tool", args...); err != nil {
		if jctx.Err() == context.DeadlineExceeded {
			err = errors.New("timed out joining the domain (KDC or replication stalled); will retry")
		}
		return false, a.fail("samba-tool domain join", fmt.Errorf("%w: %s", err, redact(lastLines(stderr, 3), pw)))
	}
	sid, err := a.readDomainSID(ctx)
	if err != nil {
		return false, a.fail("domain SID", err)
	}
	if err := fs.WriteFile(MarkerFile+".tmp", []byte(sid), 0o644); err != nil {
		return false, err
	}
	if err := fs.Rename(MarkerFile+".tmp", MarkerFile); err != nil {
		return false, err
	}
	_ = fs.RemoveAll(inProgressFile)
	provBy := "joined"
	if b.ReadOnly {
		provBy = "rodc-joined"
	}
	a.update(func(s *Status) {
		s.Provisioned, s.DomainSID, s.ProvisionedBy, s.Phase = true, sid, provBy, PhaseStarting
	})
	return true, nil
}

// RestoreFile is the backup archive mounted into the first DC pod when restoring.
const RestoreFile = "/etc/cnds/restore/backup"

// restore rebuilds the domain from a backup archive instead of provisioning a fresh one. The restored
// domain keeps its original domainSID (spec §6 J5).
// destroyJoinTicket wipes the TGT a join leaves behind: its ccache file, the KRB5CCNAME binding and the
// credentials inside it. A join uses a high-value principal (Administrator today, a delegated join account
// later), so its ticket must not linger on the volume where a pod compromise could reuse it (S-08). Best
// effort — a stray ticket is a disclosure risk, never a reason to fail a successful join.
func destroyJoinTicket(ccache string) {
	_ = exec.Command("kdestroy").Run() // uses KRB5CCNAME, still set at defer time
	_ = os.Unsetenv("KRB5CCNAME")
	_ = os.Remove(ccache)
}

func (a *Agent) restore(ctx context.Context) (bool, error) {
	a.update(func(s *Status) { s.Phase, s.Error, s.Reason = PhaseProvisioning, "", "restoring from backup" })
	if !a.FS.Exists(RestoreFile) {
		a.update(func(s *Status) { s.Phase, s.Reason = PhaseFailed, "BackupNotMounted" })
		return false, errors.New("backup archive not mounted")
	}
	if err := a.FS.WriteFile(inProgressFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		return false, err
	}
	// restore wants an empty target dir; the state volume has lost+found and the dirs Prepare created.
	// Restore into a fresh subdir, then move its contents to the volume root.
	tmp := samba.StateDir + "/.restore"
	_ = a.FS.RemoveAll(tmp)
	if err := a.FS.MkdirAll(tmp); err != nil {
		return false, err
	}
	args := []string{"domain", "backup", "restore",
		"--backup-file=" + RestoreFile, "--targetdir=" + tmp, "--newservername=" + a.hostName(),
		// Store NT ACLs in user.NTACL, like provisioning: the container is unprivileged.
		"--option=acl_xattr:security_acl_name = user.NTACL"}
	// Pin the restored DC's IP so restore registers its A record on the Service address (not the old DC's),
	// like provision's --host-ip. Without it the restored DC's DNS/own records are left stale.
	if b, berr := a.bootstrap(); berr == nil && b.HostIP != "" {
		args = append(args, "--host-ip="+b.HostIP)
	}
	_, stderr, err := a.Runner.Run(ctx, "", "samba-tool", args...)
	if err != nil {
		return false, a.fail("samba-tool domain backup restore", fmt.Errorf("%w: %s", err, lastLines(stderr, 3)))
	}
	entries, err := a.FS.ReadDir(tmp)
	if err != nil {
		return false, err
	}
	for _, name := range entries {
		_ = a.FS.RemoveAll(samba.StateDir + "/" + name)
		if err := a.FS.Rename(tmp+"/"+name, samba.StateDir+"/"+name); err != nil {
			return false, a.fail("move restored data", err)
		}
	}
	_ = a.FS.RemoveAll(tmp)
	// samba-tool domain backup restore writes SYSVOL under <targetdir>/state/sysvol (the path in the
	// smb.conf it generates), but our running smb.conf serves /var/lib/samba/sysvol. After the move above
	// SYSVOL sits at <state>/state/sysvol, so the sysvol share has no backing dir and GPOs never reach
	// clients. Relocate it to where our config serves it. A rename on the same volume keeps the NT ACL
	// xattrs samba-tool already applied from the backup's .NTACL entries — do NOT re-extract or
	// sysvolreset here, which would drop the restored ACLs (sysvolreset stays a manual last resort).
	if restored := samba.StateDir + "/state/sysvol"; a.FS.Exists(restored) {
		final := samba.StateDir + "/sysvol"
		if !a.FS.Exists(final) {
			if err := a.FS.Rename(restored, final); err != nil {
				return false, a.fail("relocate restored SYSVOL", err)
			}
		}
	}
	// The restored Administrator password is the backup's, which the operator cannot know. Make the
	// operator's admin Secret authoritative: reset Administrator to the mounted password (offline, against
	// the restored DB — no running samba, no auth). Without this, a joining DC — and any admin operation —
	// fails to kinit Administrator (the join uses this same mounted password), so an orchestrated restore
	// (which joins the final DC under the original name) could never complete.
	if pwb, perr := a.FS.ReadFile(PasswordFile); perr == nil {
		if pw := strings.TrimRight(string(pwb), "\r\n"); pw != "" {
			if _, stderr, serr := a.Runner.Run(ctx, "", "samba-tool", "user", "setpassword", "Administrator",
				"--newpassword="+pw, "-H", samba.StateDir+"/private/sam.ldb"); serr != nil {
				return false, a.fail("reset Administrator after restore", fmt.Errorf("%w: %s", serr, redact(lastLines(stderr, 2), pw)))
			}
		}
	}
	sid, err := a.readDomainSID(ctx)
	if err != nil {
		return false, a.fail("domain SID", err)
	}
	if err := a.FS.WriteFile(MarkerFile+".tmp", []byte(sid), 0o644); err != nil {
		return false, err
	}
	if err := a.FS.Rename(MarkerFile+".tmp", MarkerFile); err != nil {
		return false, err
	}
	// Persist that this volume is a restore so ensureLocatorDNS keeps writing the zone apex/locator across pod
	// recreates (the ghost nTDSDSA inflates DCCount — see RestoredMarkerFile). Best-effort: a missing marker
	// only degrades to the pre-fix behaviour, never blocks the restore.
	_ = a.FS.WriteFile(RestoredMarkerFile, []byte(sid), 0o644)
	_ = a.FS.RemoveAll(inProgressFile)
	a.update(func(s *Status) {
		s.Provisioned, s.DomainSID, s.ProvisionedBy, s.Phase = true, sid, "restored", PhaseStarting
	})
	return true, nil
}

// hostName returns this DC's host name (HOSTNAME env, set from the pod).
func (a *Agent) hostName() string {
	if h := os.Getenv("HOSTNAME"); h != "" {
		return h
	}
	return "dc-0"
}

func (a *Agent) provision(ctx context.Context) (bool, error) {
	fs := a.FS
	a.update(func(s *Status) { s.Phase, s.Error, s.Reason = PhaseProvisioning, "", "" })
	raw, err := fs.ReadFile(BootstrapFile)
	if err != nil {
		return false, a.fail("bootstrap parameters", err)
	}
	var b Bootstrap
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, a.fail("bootstrap parameters", err)
	}
	pwb, err := fs.ReadFile(PasswordFile)
	pw := strings.TrimRight(string(pwb), "\r\n")
	if err != nil || pw == "" {
		a.update(func(s *Status) {
			s.Phase, s.Reason, s.Error = PhaseFailed, "AdminSecretMissing", "bootstrap password not mounted (secret or key missing)"
		})
		return false, errors.New("bootstrap password missing")
	}
	if err := fs.WriteFile(inProgressFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		return false, err
	}
	_ = fs.RemoveAll(samba.StateDir + "/etc/smb.conf") // provision refuses an existing smb.conf
	args := []string{"domain", "provision", "--server-role=dc", "--use-rfc2307", "--dns-backend=SAMBA_INTERNAL",
		"--realm=" + b.Realm, "--domain=" + b.Workgroup, "--host-name=" + b.HostName, "--host-ip=" + b.HostIP}
	for _, o := range b.Options {
		args = append(args, "--option="+o)
	}
	if b.FunctionalLevel != "" {
		// Provision at the nearest level samba-tool accepts (2012/2012_R2 are not provisionable); the schema
		// master then raises the domain to the real target. The DC must claim at least the provisioned level at
		// provision time (its own smb.conf) or samba-tool refuses "domain FL higher than DC FL", so pin it to
		// the target (always >= the provisioned level).
		args = append(args, "--function-level="+samba.FLProvisionTarget(b.FunctionalLevel),
			"--option=ad dc functional level="+b.FunctionalLevel)
	}
	// samba-tool reads the password from --adminpass only; it stays inside the pod (process list of this container).
	args = append(args, "--adminpass="+pw)
	_, stderr, err := a.Runner.Run(ctx, "", "samba-tool", args...)
	if err != nil {
		return false, a.fail("samba-tool domain provision", fmt.Errorf("%w: %s", err, redact(lastLines(stderr, 3), pw)))
	}
	sid, err := a.readDomainSID(ctx)
	if err != nil {
		return false, a.fail("domain SID", err)
	}
	// Apply the machine-account quota on the fresh domain (S-08/S-01). Only at provision, so an existing
	// domain is never changed.
	if b.MachineAccountQuota != nil {
		if err := a.setMachineAccountQuota(ctx, *b.MachineAccountQuota); err != nil {
			return false, a.fail("machine account quota", err)
		}
	}
	if err := fs.WriteFile(MarkerFile+".tmp", []byte(sid), 0o644); err != nil {
		return false, err
	}
	if err := fs.Rename(MarkerFile+".tmp", MarkerFile); err != nil {
		return false, err
	}
	_ = fs.RemoveAll(inProgressFile)
	a.update(func(s *Status) {
		s.Provisioned, s.DomainSID, s.ProvisionedBy, s.Phase = true, sid, "this-pod", PhaseStarting
	})
	return true, nil
}

// setMachineAccountQuota writes ms-DS-MachineAccountQuota on the domain NC. It is called only right after a
// fresh provision, so an existing domain's value is never changed under the operator's feet (S-08/S-01).
func (a *Agent) setMachineAccountQuota(ctx context.Context, q int32) error {
	sam := samba.StateDir + "/private/sam.ldb"
	out, _, err := a.Runner.Run(ctx, "", "ldbsearch", "-H", sam, "-s", "base", "-b", "", "defaultNamingContext")
	if err != nil {
		return err
	}
	base := ldifValue(out, "defaultNamingContext")
	if base == "" {
		return errors.New("no defaultNamingContext")
	}
	ldif := fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: ms-DS-MachineAccountQuota\nms-DS-MachineAccountQuota: %d\n", base, q)
	if _, stderr, err := a.Runner.Run(ctx, ldif, "ldbmodify", "-H", sam); err != nil {
		return fmt.Errorf("ldbmodify ms-DS-MachineAccountQuota: %w: %s", err, lastLines(stderr, 2))
	}
	return nil
}

func (a *Agent) fail(what string, err error) error {
	err = fmt.Errorf("%s: %w", what, err)
	a.update(func(s *Status) { s.Phase, s.Error = PhaseFailed, err.Error() })
	return err
}

func (a *Agent) readDomainSID(ctx context.Context) (string, error) {
	sam := samba.StateDir + "/private/sam.ldb"
	out, _, err := a.Runner.Run(ctx, "", "ldbsearch", "-H", sam, "-s", "base", "-b", "", "defaultNamingContext")
	if err != nil {
		return "", err
	}
	base := ldifValue(out, "defaultNamingContext")
	if base == "" {
		return "", errors.New("no defaultNamingContext")
	}
	out, _, err = a.Runner.Run(ctx, "", "ldbsearch", "-H", sam, "-s", "base", "-b", base, "objectSid")
	if err != nil {
		return "", err
	}
	sid := ldifValue(out, "objectSid")
	if !strings.HasPrefix(sid, "S-1-5-21-") {
		return "", fmt.Errorf("unexpected domain SID %q", sid)
	}
	return sid, nil
}

// readDomainFL reads the domain's functional level offline from sam.ldb (msDS-Behavior-Version on the domain
// NC root), returning it as an enum string ("2016"…) or empty when it cannot be determined. It needs no
// running samba, so it works on a freshly joined volume before the DC starts — which is where it matters: a
// DC that joined a forest above 2008_R2 must claim that level in smb.conf or samba refuses to prime.
func (a *Agent) readDomainFL(ctx context.Context) string {
	sam := samba.StateDir + "/private/sam.ldb"
	out, _, err := a.Runner.Run(ctx, "", "ldbsearch", "-H", sam, "-s", "base", "-b", "", "defaultNamingContext")
	if err != nil {
		return ""
	}
	base := ldifValue(out, "defaultNamingContext")
	if base == "" {
		return ""
	}
	out, _, err = a.Runner.Run(ctx, "", "ldbsearch", "-H", sam, "-s", "base", "-b", base, "msDS-Behavior-Version")
	if err != nil {
		return ""
	}
	return samba.FLFromBehaviorVersion(ldifValue(out, "msDS-Behavior-Version"))
}

// remoteDomainFL reads the functional level of an already-existing forest from a DC at seed, before this pod
// joins it, so the join can advertise a matching level (see the join builder). The rootDSE's
// domainFunctionality is world-readable, so one anonymous LDAP read of the seed address suffices -- no DC
// name, SPN, DNS or ticket needed, which keeps it working during the join window against any AD source.
// Empty when it cannot be determined (seed unset, unreachable, or the attribute absent); the caller then
// leaves samba-tool's own default in place.
func (a *Agent) remoteDomainFL(ctx context.Context, seed string) string {
	if seed == "" {
		return ""
	}
	out, _, err := a.Runner.Run(ctx, "", "ldbsearch", "-H", "ldap://"+seed,
		"--use-kerberos=off", "-N", "-s", "base", "-b", "", "domainFunctionality")
	if err != nil {
		return ""
	}
	return samba.FLFromBehaviorVersion(ldifValue(out, "domainFunctionality"))
}

func ldifValue(out, attr string) string {
	for l := range strings.SplitSeq(out, "\n") {
		if v, ok := strings.CutPrefix(l, attr+": "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "<redacted>")
}
