package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/cloudnative-ds/cnds/internal/samba"
)

// errNoJoinOrder is returned by ensureJoined when the member is not joined and the operator has not asked it
// to bootstrap (no join order). It is not a failure: the member waits, serving /status as WaitingForBootstrap,
// until the operator re-enables bootstrap — which it does once it sees that phase (S-08 2b, state-loss rejoin).
var errNoJoinOrder = errors.New("not joined and no join order")

// Role of the agent, from the CNDS_ROLE env. Empty means domain controller.
const (
	RoleEnv        = "CNDS_ROLE"
	RoleFileServer = "fileserver"

	// Files the operator mounts for a file server, under samba.ConfigDir.
	MemberConfigFile = samba.ConfigDir + "/member.json"
	SharesFile       = samba.ConfigDir + "/shares.json"
	JoinUserFile     = "/etc/cnds/join/username"
	JoinPassFile     = "/etc/cnds/join/password"
	joinedMarker     = MarkerDir + "/joined"
	// MemberKeytab is the shared path where the join init container drops the machine keytab for a
	// consumer container (e.g. FreeRADIUS). Matches `dedicated keytab file` in the member smb.conf.
	MemberKeytab = "/op/keytab/krb5.keytab"
)

// MemberConfig is written by the operator into the file server ConfigMap.
type MemberConfig struct {
	Realm     string `json:"realm"`
	Workgroup string `json:"workgroup"`
	// RegisterFQDN and RegisterIP point the member's AD name at its Service address, so Kerberos clients
	// reach it by name (hairpin to the pod IP does not work; same reason as the DC).
	RegisterFQDN string `json:"registerFQDN,omitempty"`
	RegisterIP   string `json:"registerIP,omitempty"`
	// JoinCreateComputer, when set, is the `net ads join createcomputer=` path (slash-separated, from the
	// domain root) so the member's computer account lands in the delegated machines OU (S-08). Empty = the
	// account is created at the domain default (Administrator join).
	JoinCreateComputer string `json:"joinCreateComputer,omitempty"`
	// Seed is the address of the DC this member joins. The join pins its krb5 KDC to it (see joinKrb5Conf):
	// SRV discovery would add a _kerberos._udp KDC that kinit contacts over UDP, and UDP to the DC's
	// LoadBalancer Service is an unreliable in-cluster black hole that hangs the join at kinit. Empty = SRV.
	Seed string `json:"seed,omitempty"`
}

// Share describes one SMB share for ACL application.
type Share struct {
	Name            string   `json:"name"`
	Path            string   `json:"path"`
	ReadWriteGroups []string `json:"readWriteGroups,omitempty"`
	ReadOnlyGroups  []string `json:"readOnlyGroups,omitempty"`
}

// IsFileServer reports whether this pod is a file server member.
func IsFileServer() bool { return os.Getenv(RoleEnv) == RoleFileServer }

// JoinInit runs as an init container: it joins the domain once and populates the dedicated keytab (its path
// comes from the mounted member smb.conf), then exits, leaving the keytab for the main container (e.g.
// FreeRADIUS with rlm_krb5). No daemon runs afterwards, so the machine password is never rotated and the
// keytab stays valid. It is the reusable "member keytab" brick.
func (a *Agent) JoinInit(ctx context.Context) error {
	for _, d := range []string{samba.StateDir + "/private", samba.StateDir + "/etc", "/run/samba", MarkerDir} {
		if err := a.FS.MkdirAll(d); err != nil {
			return err
		}
	}
	if err := linkSystemConfig(); err != nil {
		return a.fail("system configuration links", err)
	}
	if err := a.installConfig(ctx); err != nil {
		return a.fail("configuration", err)
	}
	if err := a.ensureJoined(ctx); err != nil {
		if errors.Is(err, errNoJoinOrder) {
			return nil // not joined and no order: exit 0 so the main container comes up and waits (no keytab yet)
		}
		return err
	}
	// Populate the dedicated keytab (its path is set by `dedicated keytab file` in the member smb.conf).
	if _, stderr, err := a.Runner.Run(ctx, "", "net", "ads", "keytab", "create", "-k"); err != nil {
		return fmt.Errorf("net ads keytab create: %w: %s", err, lastLines(stderr, 2))
	}
	// The consumer container runs unprivileged; make the keytab readable by it (shared emptyDir, same pod).
	if a.FS.Exists(MemberKeytab) {
		_ = os.Chmod(MemberKeytab, 0o644)
	}
	return nil
}

// ServeMember is the run loop of a file server pod: link config, join the domain once, apply share ACLs,
// then run winbindd and smbd. It returns when a daemon exits or ctx is done.
func (a *Agent) ServeMember(ctx context.Context) error {
	srv := &http.Server{Addr: fmt.Sprintf(":%d", StatusPort), Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	if err := a.FS.MkdirAll(MarkerDir); err != nil {
		return err
	}
	for _, d := range []string{samba.StateDir + "/private", samba.StateDir + "/etc", "/run/samba"} {
		if err := a.FS.MkdirAll(d); err != nil {
			return err
		}
	}
	if err := linkSystemConfig(); err != nil {
		return a.fail("system configuration links", err)
	}
	// smb.conf comes from the ConfigMap, like the DC.
	if err := a.installConfig(ctx); err != nil {
		return a.fail("configuration", err)
	}
	if err := a.ensureJoined(ctx); err != nil {
		if errors.Is(err, errNoJoinOrder) {
			// Lost state and no bootstrap order: keep serving /status as WaitingForBootstrap so the operator
			// sees it and re-enables bootstrap (it recreates this pod with the order). Do not crash.
			a.update(func(s *Status) {
				s.Phase, s.Reason = PhaseWaitingForBootstrap, "not joined; waiting for the operator to re-enable bootstrap"
			})
			<-ctx.Done()
			return nil
		}
		a.update(func(s *Status) { s.Phase = PhaseFailed })
		return err
	}
	if _, _, err := a.Runner.Run(ctx, "", "winbindd", "-D"); err != nil {
		return a.fail("start winbindd", err)
	}
	a.registerAddressWithRetry(ctx)
	if err := a.applyShareACLs(ctx); err != nil {
		// Not fatal: report it and keep serving; a missing group may appear later.
		a.update(func(s *Status) { s.DirectoryError = err.Error() })
	}
	a.update(func(s *Status) { s.Phase, s.SambaRunning = PhaseRunning, true })
	go a.watchConfig(ctx) // hot-reload smb.conf + share ACLs on ConfigMap changes, without a pod restart
	return a.runDaemon(ctx, "smbd")
}

// ensureJoined joins the domain once. The marker (secrets.tdb or our joined flag) prevents a second join.
func (a *Agent) ensureJoined(ctx context.Context) error {
	// Only our own marker means a successful join. secrets.tdb may exist without a valid join (a failed
	// attempt leaves it behind), so it is not a join indicator.
	if a.FS.Exists(joinedMarker) {
		a.update(func(s *Status) { s.Phase = PhaseStarting })
		return nil
	}
	if os.Getenv(BootstrapEnv) != "provision" {
		a.update(func(s *Status) {
			s.Phase, s.Reason = PhaseWaitingForBootstrap, "not joined and this pod has no join order"
		})
		return errNoJoinOrder
	}
	pass, perr := a.FS.ReadFile(JoinPassFile)
	if perr != nil || len(pass) == 0 {
		a.update(func(s *Status) { s.Phase, s.Reason = PhaseFailed, "JoinSecretMissing" })
		return fmt.Errorf("join password not mounted")
	}
	a.update(func(s *Status) { s.Phase = PhaseProvisioning })
	// A previous attempt may have left a partial secrets.tdb without a marker: start clean.
	_ = a.FS.RemoveAll(samba.StateDir + "/private/secrets.tdb")
	// The username file is optional: a local domain join uses Administrator.
	username := "Administrator"
	if user, err := a.FS.ReadFile(JoinUserFile); err == nil && strings.TrimSpace(string(user)) != "" {
		username = strings.TrimSpace(string(user))
	}
	password := strings.TrimRight(string(pass), "\r\n")
	// The hardened DC blocks NTLM, and `net ads join` otherwise looks up the DC over NTLM RPC. Obtain a
	// Kerberos ticket first and join with it (-k).
	cfg, ok := a.memberConfig()
	if !ok || cfg.Realm == "" {
		return fmt.Errorf("realm not set in member config")
	}
	realm := cfg.Realm
	if err := a.FS.WriteFile(samba.StateDir+"/private/krb5.conf", []byte(joinKrb5Conf(realm, cfg.Seed)), 0o644); err != nil {
		return err
	}
	ccache := samba.StateDir + "/.cnds/join.ccache"
	_ = os.Setenv("KRB5CCNAME", ccache)
	defer destroyJoinTicket(ccache) // S-08: never leave the join TGT on the volume after the join
	// Bound the kinit (see agent.join): an unresponsive KDC must yield a retryable failure, not a permanent
	// wedge where this join step never returns.
	kctx, kcancel := context.WithTimeout(ctx, joinKinitTimeout)
	defer kcancel()
	kinit := exec.CommandContext(kctx, "kinit", username+"@"+realm)
	kinit.Stdin = strings.NewReader(password + "\n")
	if kout, kerr := kinit.CombinedOutput(); kerr != nil {
		if kctx.Err() == context.DeadlineExceeded {
			kerr = errors.New("timed out waiting for the KDC to reply; will retry")
		}
		return fmt.Errorf("kinit %s: %w: %s", username, kerr, redact(lastLines(string(kout), 2), password))
	}
	joinArgs := []string{"ads", "join", "-k"}
	if cfg.JoinCreateComputer != "" { // land the computer account in the delegated machines OU (S-08)
		joinArgs = append(joinArgs, "createcomputer="+cfg.JoinCreateComputer)
	}
	out, err := exec.CommandContext(ctx, "net", joinArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("net ads join: %w: %s", err, redact(lastLines(string(out), 3), password))
	}
	if werr := a.FS.WriteFile(joinedMarker, []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); werr != nil {
		return werr
	}
	a.update(func(s *Status) { s.Phase = PhaseStarting })
	return nil
}

// registerAddress points the member's AD name at its Service address (best-effort; the machine account
// may update its own A record). Hairpin to the pod IP does not work, so clients must use this name. Returns
// an error so the caller can retry: the DNS server lives on a DC that may not be ready when the member starts.
func (a *Agent) registerAddress(ctx context.Context) error {
	raw, err := a.FS.ReadFile(MemberConfigFile)
	if err != nil {
		return nil // nothing to register
	}
	var m MemberConfig
	if json.Unmarshal(raw, &m) != nil || m.RegisterFQDN == "" || m.RegisterIP == "" {
		return nil
	}
	// net ads uses the machine account over Kerberos and replaces the A record of this name, so a stale
	// pod IP from an earlier start is overwritten with the Service address.
	if _, stderr, err := a.Runner.Run(ctx, "", "net", "ads", "dns", "register", m.RegisterFQDN, m.RegisterIP, "-P"); err != nil {
		msg := "dns register: " + firstLine(stderr)
		a.update(func(s *Status) { s.DirectoryError = msg })
		return errors.New(msg)
	}
	// Success: clear a previous dns-register error (don't clobber an unrelated ACL/reload error).
	a.update(func(s *Status) {
		if strings.HasPrefix(s.DirectoryError, "dns register:") {
			s.DirectoryError = ""
		}
	})
	return nil
}

// registerAddressWithRetry runs the DNS registration once synchronously (the common case: the DC is ready),
// then, if it failed, keeps retrying in the background with capped backoff. The member keeps serving SMB
// meanwhile; the A record and the stale ConfigApplied=False condition self-heal once the DC answers.
func (a *Agent) registerAddressWithRetry(ctx context.Context) {
	if err := a.registerAddress(ctx); err == nil {
		return
	}
	go func() {
		backoff := 5 * time.Second
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if err := a.registerAddress(ctx); err == nil {
				return
			}
			if backoff < time.Minute {
				backoff *= 2
			}
		}
	}()
}

// applyShareACLs sets the NT ACL of each share directory from its read/write groups, resolving group SIDs
// through winbind. It is idempotent: setting the same ACL twice is a no-op in effect.
func (a *Agent) applyShareACLs(ctx context.Context) error {
	raw, err := a.FS.ReadFile(SharesFile)
	if err != nil {
		return err
	}
	var shares []Share
	if err := json.Unmarshal(raw, &shares); err != nil {
		return err
	}
	var served []string
	var firstErr error
	for _, sh := range shares {
		if err := a.applyShareACL(ctx, sh); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		served = append(served, sh.Name)
	}
	a.update(func(s *Status) { s.Shares = served })
	return firstErr
}

// applyShareACL creates the share directory and sets its NT ACL from the share's read/write groups.
// acl_xattr is the security boundary; POSIX 0777 is opened so mapped users can create files.
func (a *Agent) applyShareACL(ctx context.Context, sh Share) error {
	if err := a.FS.MkdirAll(sh.Path); err != nil {
		return err
	}
	_, _, _ = a.Runner.Run(ctx, "", "chmod", "0777", sh.Path)
	sddl, err := a.shareSDDL(ctx, sh)
	if err != nil {
		return err
	}
	if _, stderr, err := a.Runner.Run(ctx, "", "samba-tool", "ntacl", "set", sddl, sh.Path); err != nil {
		return fmt.Errorf("ntacl %s: %w: %s", sh.Name, err, firstLine(stderr))
	}
	return nil
}

// shareSDDL builds the security descriptor: BUILTIN\Administrators and SYSTEM full control, read-write
// groups Change (0x1301bf), read-only groups Read&Execute (0x1200a9).
func (a *Agent) shareSDDL(ctx context.Context, sh Share) (string, error) {
	aces := []string{"(A;OICI;FA;;;BA)", "(A;OICI;FA;;;SY)"}
	add := func(groups []string, mask string) error {
		for _, g := range groups {
			sid, err := a.groupSID(ctx, g)
			if err != nil {
				return err
			}
			aces = append(aces, fmt.Sprintf("(A;OICI;%s;;;%s)", mask, sid))
		}
		return nil
	}
	if err := add(sh.ReadWriteGroups, "0x1301bf"); err != nil {
		return "", err
	}
	if err := add(sh.ReadOnlyGroups, "0x1200a9"); err != nil {
		return "", err
	}
	return "O:SYG:SYD:P" + strings.Join(aces, ""), nil
}

// groupSID resolves an AD group name to its SID through winbind.
func (a *Agent) groupSID(ctx context.Context, group string) (string, error) {
	out, stderr, err := a.Runner.Run(ctx, "", "wbinfo", "-n", group)
	if err != nil {
		return "", fmt.Errorf("resolve group %q: %w: %s", group, err, firstLine(stderr))
	}
	sid := strings.Fields(strings.TrimSpace(out))
	if len(sid) == 0 || !strings.HasPrefix(sid[0], "S-1-") {
		return "", fmt.Errorf("group %q did not resolve to a SID: %q", group, out)
	}
	return sid[0], nil
}

// runDaemon starts a Samba daemon in the foreground and supervises it until ctx is done.
func (a *Agent) runDaemon(ctx context.Context, name string) error {
	cmd := exec.Command(name, "--foreground", "--no-process-group", "--debug-stdout")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return a.fail("start "+name, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		a.update(func(s *Status) { s.SambaRunning = false })
		return fmt.Errorf("%s exited: %v", name, err)
	case <-ctx.Done():
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				log.Printf("%s exited after interrupt: %v", name, err)
			}
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			if err := <-done; err != nil {
				log.Printf("%s killed after shutdown timeout: %v", name, err)
			}
		}
		return nil
	}
}

// memberRealm reads the realm from the mounted member config.
func (a *Agent) memberConfig() (MemberConfig, bool) {
	raw, err := a.FS.ReadFile(MemberConfigFile)
	if err != nil {
		return MemberConfig{}, false
	}
	var m MemberConfig
	if json.Unmarshal(raw, &m) != nil {
		return MemberConfig{}, false
	}
	return m, true
}
