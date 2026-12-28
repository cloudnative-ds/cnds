package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/cloudnative-ds/cnds/internal/samba"
)

// watchConfig hot-reloads the file server when the operator changes its ConfigMap (smb.conf + share ACLs),
// instead of the pod being recreated. On a change it re-applies NT ACLs, installs the validated conf, tells
// smbd to reload, and closes only the connections whose access was revoked — open sessions otherwise survive.
// The operator keeps recreating the pod only for non-reloadable (PodSpec) changes; see fileserver_controller.
func (a *Agent) watchConfig(ctx context.Context) {
	// Baseline: whatever ServeMember already applied at startup. React only to later changes.
	_, shares, hash, err := a.snapshotConfig()
	last, applied := hash, shares
	if err != nil {
		last = ""
	}
	a.update(func(s *Status) { s.AppliedConfigHash = last })

	var evCh <-chan fsnotify.Event
	var errCh <-chan error
	if w, werr := fsnotify.NewWatcher(); werr == nil {
		defer func() { _ = w.Close() }()
		if w.Add(samba.ConfigDir) == nil {
			evCh, errCh = w.Events, w.Errors
		}
	}
	// Poll as a safety net: inotify events can be missed, and kubelet ConfigMap propagation is already
	// minute-scale, so a 30s poll costs almost nothing.
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()

	var debounce <-chan time.Time
	trigger := func() {
		if debounce == nil {
			debounce = time.After(2 * time.Second) // coalesce the burst kubelet emits on a swap
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-evCh:
			trigger()
		case err := <-errCh:
			_ = err // ignore watcher errors; the poll ticker covers us
		case <-tick.C:
			trigger()
		case <-debounce:
			debounce = nil
			smbConf, newShares, h, serr := a.snapshotConfig()
			if serr != nil || h == last {
				continue
			}
			if rerr := a.reloadConfig(ctx, smbConf, newShares, applied, h); rerr != nil {
				a.update(func(s *Status) { s.DirectoryError = "reload: " + rerr.Error() })
				continue // keep the old config live; retry on the next event or poll
			}
			last, applied = h, newShares
		}
	}
}

// snapshotConfig reads smb.conf and shares.json as one consistent set. A ConfigMap volume exposes its files
// as symlinks into a timestamped `..data` directory that kubelet swaps atomically; resolving `..data` once
// avoids reading one file from the old version and the other from the new.
func (a *Agent) snapshotConfig() (smbConf []byte, shares []Share, hash string, err error) {
	dir := samba.ConfigDir
	if resolved, rerr := filepath.EvalSymlinks(filepath.Join(samba.ConfigDir, "..data")); rerr == nil {
		dir = resolved
	}
	smbConf, err = a.FS.ReadFile(filepath.Join(dir, "smb.conf"))
	if err != nil {
		return nil, nil, "", err
	}
	sharesRaw, serr := a.FS.ReadFile(filepath.Join(dir, "shares.json"))
	if serr == nil {
		_ = json.Unmarshal(sharesRaw, &shares)
	}
	sum := sha256.Sum256(append(append([]byte{}, smbConf...), sharesRaw...))
	return smbConf, shares, hex.EncodeToString(sum[:]), nil
}

// reloadConfig applies a config change without restarting smbd. Order matters (Samba semantics): validate
// first, pose the NT ACLs before the new conf is live, install atomically, then reload and revoke. smbd would
// reload smb.conf on its own (periodic mtime check); doing the steps here keeps them ordered and consistent.
func (a *Agent) reloadConfig(ctx context.Context, smbConf []byte, newShares, prevShares []Share, hash string) error {
	dst := samba.StateDir + "/etc/smb.conf"
	cand := dst + ".candidate"
	if err := a.FS.WriteFile(cand, smbConf, 0o644); err != nil {
		return err
	}
	if _, stderr, err := a.Runner.Run(ctx, "", "testparm", "-s", cand); err != nil {
		_ = a.FS.RemoveAll(cand)
		return fmt.Errorf("config rejected by testparm: %s", firstLine(stderr))
	}
	// Apply NT ACLs for new or ACL-changed shares before the new conf is served.
	prev := shareMap(prevShares)
	var served []string
	var firstErr error
	for _, sh := range newShares {
		if old, existed := prev[sh.Name]; existed && sameGroups(old, sh) {
			served = append(served, sh.Name) // unchanged since last success: ACL already in place
			continue
		}
		if err := a.applyShareACL(ctx, sh); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue // ACL failed: NOT served (same semantics as startup applyShareACLs — Q-05)
		}
		served = append(served, sh.Name)
	}
	// Install the validated conf atomically, then tell every Samba daemon to reload it.
	if err := a.FS.Rename(cand, dst); err != nil {
		return err
	}
	if _, stderr, err := a.Runner.Run(ctx, "", "smbcontrol", "all", "reload-config"); err != nil {
		return fmt.Errorf("smbcontrol reload-config: %s", firstLine(stderr))
	}
	// reload-config does not touch existing connections: their share access was cached at connect time.
	// close-denied-share recomputes each connection's access and closes only those that lost it; close-share
	// drops connections to a share that no longer exists. Added rights apply to new connections on their own.
	cur := shareMap(newShares)
	for _, sh := range newShares {
		if old, existed := prev[sh.Name]; existed && !sameGroups(old, sh) {
			_, _, _ = a.Runner.Run(ctx, "", "smbcontrol", "smbd", "close-denied-share", sh.Name)
		}
	}
	for name := range prev {
		if _, still := cur[name]; !still {
			_, _, _ = a.Runner.Run(ctx, "", "smbcontrol", "smbd", "close-share", name)
		}
	}
	// Memorize the hash as applied ONLY on a fully successful pose (Q-05). If any ACL failed, the conf is live
	// but the directory ACLs are incomplete: leave AppliedConfigHash where it was and return the error. The
	// watch loop then keeps its old `last`/`applied`, so the next poll re-detects the diff and re-poses the
	// failed ACL (it was not skipped, as `applied` still excludes the share whose groups did not take).
	a.update(func(s *Status) {
		s.Shares = served
		if firstErr != nil {
			s.DirectoryError = firstErr.Error()
			return
		}
		s.AppliedConfigHash = hash
		s.DirectoryError = ""
	})
	return firstErr
}

func shareMap(shares []Share) map[string]Share {
	m := make(map[string]Share, len(shares))
	for _, s := range shares {
		m[s.Name] = s
	}
	return m
}

// sameGroups reports whether two shares grant the same access. The operator renders the group lists
// deterministically, so an ordered compare is enough.
func sameGroups(a, b Share) bool {
	return equalStrings(a.ReadWriteGroups, b.ReadWriteGroups) && equalStrings(a.ReadOnlyGroups, b.ReadOnlyGroups)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
