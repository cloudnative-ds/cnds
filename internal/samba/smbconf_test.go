package samba

import (
	"strings"
	"testing"
)

func baseConfig() Config {
	return Config{
		Realm: "CORP.EXAMPLE.ORG", Workgroup: "CORP", NetbiosHostName: "DC-0",
		RegisteredIP: "192.168.0.210", DNSForwarders: []string{"10.43.0.10"}, Profile: ProfileHardened,
	}
}

func mustRender(t *testing.T, c Config) (string, []Weakening) {
	t.Helper()
	out, weak, err := Render(c)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return out, weak
}

func TestRenderHardenedContainsBaseline(t *testing.T) {
	out, weak := mustRender(t, baseConfig())
	if len(weak) != 0 {
		t.Fatalf("unexpected weakening: %v", weak)
	}
	for _, want := range []string{
		"server min protocol = SMB3_11", "server signing = mandatory", "server smb encrypt = required",
		"ntlm auth = disabled", "ldap server require strong auth = yes", "restrict anonymous = 2",
		"disable netbios = yes", "smb ports = 445", "kerberos encryption types = strong",
		"acl_xattr:security_acl_name = user.NTACL", "rpc server port:drsuapi = 49152",
		"rpc server dynamic port range = 49153-49167",
		"dns update command = /usr/sbin/samba_dnsupdate --current-ip=192.168.0.210",
		"dns forwarder = 10.43.0.10", "tls certfile = /etc/cnds/tls/tls.crt",
		"path = /var/lib/samba/sysvol/corp.example.org/scripts",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRenderCompatibleHasNoHardening(t *testing.T) {
	c := baseConfig()
	c.Profile = ProfileCompatible
	out, _ := mustRender(t, c)
	if strings.Contains(out, "ntlm auth") || strings.Contains(out, "server min protocol") {
		t.Fatalf("Compatible must keep Samba defaults:\n%s", out)
	}
	if !strings.Contains(out, "acl_xattr:security_acl_name = user.NTACL") {
		t.Fatal("imposed parameters must be present in every profile")
	}
}

func TestRenderIsDeterministic(t *testing.T) {
	c := baseConfig()
	c.Overrides = map[string]string{"log level": "1", "ntlm auth": "ntlmv2-only", "server string": "lab"}
	a, _ := mustRender(t, c)
	for range 20 {
		b, _ := mustRender(t, c)
		if a != b {
			t.Fatal("rendering is not deterministic")
		}
	}
}

func TestWeakeningOverrideIsDetectedAndApplied(t *testing.T) {
	c := baseConfig()
	c.Overrides = map[string]string{"NTLM  Auth": "ntlmv2-only", "log level": "2"}
	out, weak := mustRender(t, c)
	if len(weak) != 1 || weak[0].Parameter != "ntlm auth" || weak[0].Value != "ntlmv2-only" {
		t.Fatalf("weakening = %v", weak)
	}
	if strings.Count(out, "ntlm auth") != 0 && !strings.Contains(out, "ntlm auth = ntlmv2-only") {
		t.Fatalf("override not applied:\n%s", out)
	}
	if strings.Contains(out, "= disabled") {
		t.Fatalf("hardened value must be replaced, not duplicated:\n%s", out)
	}
}

func TestOverrideEqualToHardenedIsNotWeakening(t *testing.T) {
	c := baseConfig()
	c.Overrides = map[string]string{"server signing": "MANDATORY"}
	_, weak := mustRender(t, c)
	if len(weak) != 0 {
		t.Fatalf("same value with other case is not a weakening: %v", weak)
	}
}

func TestOverrideInCompatibleIsNeverWeakening(t *testing.T) {
	c := baseConfig()
	c.Profile = ProfileCompatible
	c.Overrides = map[string]string{"ntlm auth": "ntlmv1-permitted"}
	_, weak := mustRender(t, c)
	if len(weak) != 0 {
		t.Fatalf("Compatible has no baseline to weaken: %v", weak)
	}
}

func TestImposedParametersCannotBeOverridden(t *testing.T) {
	for _, k := range []string{"realm", "acl_xattr:security_acl_name", "RPC Server Port:drsuapi", "dns update command", "tls keyfile"} {
		c := baseConfig()
		c.Overrides = map[string]string{k: "x"}
		if _, _, err := Render(c); err == nil {
			t.Errorf("override of %q must be rejected", k)
		}
	}
}

func TestInjectionIsRejected(t *testing.T) {
	for k, v := range map[string]string{
		"log level":     "1\n[evil]\npath = /",
		"[evil]":        "x",
		"a = b":         "c",
		"server string": "x\r\ninclude = /tmp/x",
	} {
		c := baseConfig()
		c.Overrides = map[string]string{k: v}
		if _, _, err := Render(c); err == nil {
			t.Errorf("override %q=%q must be rejected", k, v)
		}
	}
}

func TestCommandExecOverridesRejected(t *testing.T) {
	// Parameters that run a command are refused, including a spaced/upper-cased variant (normalized name).
	for _, k := range []string{"root preexec", "preexec", "panic action", "add user script", "ROOT  PREEXEC", "wins hook"} {
		c := baseConfig()
		c.Overrides = map[string]string{k: "/bin/evil"}
		if _, _, err := Render(c); err == nil {
			t.Errorf("command-exec override %q must be rejected", k)
		}
	}
	// A benign override is still accepted.
	c := baseConfig()
	c.Overrides = map[string]string{"log level": "2"}
	if _, _, err := Render(c); err != nil {
		t.Errorf("benign override must be accepted: %v", err)
	}
}

func TestProvisionOptions(t *testing.T) {
	opts := baseConfig().ProvisionOptions()
	got := strings.Join(opts, "|")
	for _, want := range []string{"acl_xattr:security_acl_name = user.NTACL", "dns forwarder = 10.43.0.10", "rpc server port:drsuapi = 49152"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %v", want, opts)
		}
	}
	if strings.Contains(got, "tls") || strings.Contains(got, "ntlm") {
		t.Errorf("provisioning must not depend on TLS or the profile: %v", opts)
	}
}

func TestRequiredFields(t *testing.T) {
	c := baseConfig()
	c.RegisteredIP = ""
	if _, _, err := Render(c); err == nil {
		t.Fatal("empty registered IP must be rejected")
	}
}
