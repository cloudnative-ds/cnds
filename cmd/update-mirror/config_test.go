package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigLoadAndMerge(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(p, []byte(`
upstream:
  products: ["Microsoft Server operating system-21H2"]
  classifications: ["Security Updates", "Critical Updates"]
  caBundle: /etc/ssl/ms/ca-bundle.pem
  limit: 5
storage:
  oci:
    repository: reg.example/updates/corp
    plainHTTP: true
    authFile: /etc/oci-auth/.dockerconfigjson
`), 0o644)

	cfg, err := loadConfig(p)
	if err != nil || cfg == nil {
		t.Fatalf("loadConfig: cfg=%v err=%v", cfg, err)
	}

	// Nothing set on the command line -> config fills everything.
	up := &upstreamCfg{}
	oci := &ociCfg{}
	var localDir string
	applyConfig(cfg, map[string]bool{}, up, oci, &localDir)
	if up.products != "Microsoft Server operating system-21H2" {
		t.Errorf("products = %q", up.products)
	}
	if up.classifications != "Security Updates,Critical Updates" {
		t.Errorf("classifications = %q", up.classifications)
	}
	if up.caFile != "/etc/ssl/ms/ca-bundle.pem" || up.limit != 5 {
		t.Errorf("caFile=%q limit=%d", up.caFile, up.limit)
	}
	if oci.repo != "reg.example/updates/corp" || !oci.plainHTTP || oci.authFile != "/etc/oci-auth/.dockerconfigjson" {
		t.Errorf("oci = %+v", oci)
	}

	// An explicitly-set flag wins over the config.
	oci2 := &ociCfg{repo: "flag-value"}
	applyConfig(cfg, map[string]bool{"oci-repository": true}, &upstreamCfg{}, oci2, &localDir)
	if oci2.repo != "flag-value" {
		t.Errorf("explicit flag overridden by config: %q", oci2.repo)
	}
}

func TestConfigAbsentNoError(t *testing.T) {
	cfg, err := loadConfig(filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	if err == nil {
		t.Errorf("explicit missing config should error")
	}
	// Default path absent -> (nil, nil), flags/env drive the run.
	if cfg != nil {
		t.Errorf("cfg should be nil on error")
	}
}
