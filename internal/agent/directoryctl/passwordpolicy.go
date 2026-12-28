package directoryctl

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// PasswordPolicyReconciler applies the domain's default password and lockout policy (spec.passwordPolicy) with
// `samba-tool domain passwordsettings set`. Managed domains only, and only on the PDC-emulator holder (the
// single directory writer, S-04). It reads the current settings first and sets ONLY the fields that differ, so
// a steady state writes nothing (no samba-tool spawn beyond the read); the drift re-check runs each resync.
type PasswordPolicyReconciler struct{ *Env }

func (r *PasswordPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	d := &sambav1.SambaDomain{}
	if err := r.Client.Get(ctx, req.NamespacedName, d); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if d.Name != r.Domain || d.Spec.PasswordPolicy == nil {
		return ctrl.Result{}, nil
	}
	// A Detached domain leaves directory configuration to the admin (RSAT): we never write its policy.
	if d.Spec.Management != sambav1.ManagementManaged {
		return ctrl.Result{}, nil
	}
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}

	var cur passwordSettings
	if out, _, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "domain", "passwordsettings", "show"); err == nil {
		cur = parsePasswordSettings(out)
	}
	flags := passwordSettingsFlags(d.Spec.PasswordPolicy, cur)
	if len(flags) > 0 {
		args := append([]string{"domain", "passwordsettings", "set"}, flags...)
		if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", args...); err != nil {
			return ctrl.Result{}, fmt.Errorf("passwordsettings set: %w: %s", err, firstLine(stderr))
		}
	}
	return ctrl.Result{RequeueAfter: r.Resync}, nil
}

// passwordSettings holds the current domain policy parsed from `samba-tool domain passwordsettings show`.
// parsed is true when the output matched the expected format (otherwise the reconciler applies all set fields,
// to converge rather than skip).
type passwordSettings struct {
	parsed                                                                                 bool
	minLength, history, minAgeDays, maxAgeDays, lockoutThreshold, lockoutDur, lockoutReset int
	complexity                                                                             bool
}

// parsePasswordSettings reads the human-readable `samba-tool domain passwordsettings show` output (one
// "Key: value" per line). Using the text form avoids the AD filetime maths of the raw directory attributes.
func parsePasswordSettings(out string) passwordSettings {
	var s passwordSettings
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		lower := strings.ToLower(line)
		val := strings.TrimSpace(line[i+1:])
		num, _ := strconv.Atoi(val)
		switch {
		case strings.HasPrefix(lower, "password complexity"):
			s.complexity, s.parsed = val == "on", true
		case strings.HasPrefix(lower, "password history length"):
			s.history, s.parsed = num, true
		case strings.HasPrefix(lower, "minimum password length"):
			s.minLength, s.parsed = num, true
		case strings.HasPrefix(lower, "minimum password age"):
			s.minAgeDays, s.parsed = num, true
		case strings.HasPrefix(lower, "maximum password age"):
			s.maxAgeDays, s.parsed = num, true
		case strings.HasPrefix(lower, "account lockout duration"):
			s.lockoutDur, s.parsed = num, true
		case strings.HasPrefix(lower, "account lockout threshold"):
			s.lockoutThreshold, s.parsed = num, true
		case strings.HasPrefix(lower, "reset account lockout after"):
			s.lockoutReset, s.parsed = num, true
		}
	}
	return s
}

// passwordSettingsFlags returns the `samba-tool domain passwordsettings set` flags for the fields of p that are
// set AND differ from the current settings (or when cur could not be parsed — then every set field is applied).
func passwordSettingsFlags(p *sambav1.PasswordPolicySpec, cur passwordSettings) []string {
	var f []string
	add := func(curVal int, want *int32, flag string) {
		if want == nil {
			return
		}
		if !cur.parsed || curVal != int(*want) {
			f = append(f, fmt.Sprintf("%s=%d", flag, *want))
		}
	}
	add(cur.minLength, p.MinLength, "--min-pwd-length")
	add(cur.history, p.HistoryLength, "--history-length")
	add(cur.minAgeDays, p.MinAgeDays, "--min-pwd-age")
	add(cur.maxAgeDays, p.MaxAgeDays, "--max-pwd-age")
	add(cur.lockoutThreshold, p.LockoutThreshold, "--account-lockout-threshold")
	add(cur.lockoutDur, p.LockoutDurationMinutes, "--account-lockout-duration")
	add(cur.lockoutReset, p.LockoutResetMinutes, "--reset-account-lockout-after")
	if p.Complexity != nil && (!cur.parsed || cur.complexity != *p.Complexity) {
		want := "off"
		if *p.Complexity {
			want = "on"
		}
		f = append(f, "--complexity="+want)
	}
	return f
}
