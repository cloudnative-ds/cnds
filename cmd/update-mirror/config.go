package main

import (
	"fmt"
	"os"
	"strings"

	"sigs.k8s.io/yaml"
)

// DefaultConfigPath is where the CLI looks for its config when --config is not given (and the operator mounts
// the CRD-derived config). Absent = fall back to flags/env.
const DefaultConfigPath = "/etc/update-mirror/config.yaml"

// Config is the declarative mirror intent (the standalone/GH-release equivalent of the UpdateMirror CRD): what
// to mirror and where. Credentials are NOT in the file — registry creds come from a dockerconfigjson (authFile)
// or OCI_USERNAME/OCI_PASSWORD, S3 creds from the bucket env. YAML (json tags, via sigs.k8s.io/yaml).
type Config struct {
	Upstream struct {
		URL             string   `json:"url,omitempty"`      // upstream server (default: Microsoft)
		Products        []string `json:"products,omitempty"` // product titles to mirror
		Classifications []string `json:"classifications,omitempty"`
		CABundle        string   `json:"caBundle,omitempty"` // path to the Microsoft Root CA bundle
		Limit           int      `json:"limit,omitempty"`    // cap updates (0 = all)
	} `json:"upstream,omitempty"`
	// Storage: exactly one destination. The mirror writes straight to it (no transit).
	Storage struct {
		OCI *struct {
			Repository string `json:"repository"`
			PlainHTTP  bool   `json:"plainHTTP,omitempty"`
			AuthFile   string `json:"authFile,omitempty"`
		} `json:"oci,omitempty"`
		Local *struct {
			Dir string `json:"dir"`
		} `json:"local,omitempty"`
		S3 *struct{} `json:"s3,omitempty"` // marker: use the bucket (OBC) environment
	} `json:"storage,omitempty"`
	// Retention: opt-in GC of superseded payloads (mirrors the CRD's spec.retention).
	Retention struct {
		KeepSupersededFor string `json:"keepSupersededFor,omitempty"` // e.g. "90d"; empty = keep everything
	} `json:"retention,omitempty"`
	// Channel is the lineage identifier stamped into the catalog (provenance). CRD side: the UpdateMirror's
	// update-channel label.
	Channel string `json:"channel,omitempty"`
}

// loadConfig reads the config from path (explicit) or the default path if it exists. Returns (nil, nil) when no
// config is present (flags/env drive the run).
func loadConfig(path string) (*Config, error) {
	explicit := path != ""
	if path == "" {
		path = DefaultConfigPath
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) && !explicit {
		return nil, nil // no config: flags/env only
	}
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return &c, nil
}

// applyConfig fills the flag-backed settings from the config for any flag NOT explicitly set on the command line
// (explicit flags win over the file). set lists the names of flags the user passed.
func applyConfig(c *Config, set map[string]bool, up *upstreamCfg, oci *ociCfg, localDir *string) {
	if c == nil {
		return
	}
	u := c.Upstream
	if u.URL != "" && !set["upstream"] {
		up.root = u.URL
	}
	if len(u.Products) > 0 && !set["products"] {
		up.products = joinCSV(u.Products)
	}
	if len(u.Classifications) > 0 && !set["classifications"] {
		up.classifications = joinCSV(u.Classifications)
	}
	if u.CABundle != "" && !set["ca-bundle"] {
		up.caFile = u.CABundle
	}
	if u.Limit != 0 && !set["limit"] {
		up.limit = u.Limit
	}
	if c.Retention.KeepSupersededFor != "" && !set["keep-superseded-for"] {
		up.keepSupersededFor = c.Retention.KeepSupersededFor
	}
	if c.Channel != "" && !set["update-channel"] {
		up.channel = c.Channel
	}
	switch {
	case c.Storage.Local != nil && !set["local-dir"]:
		*localDir = c.Storage.Local.Dir
	case c.Storage.OCI != nil:
		if !set["oci-repository"] {
			oci.repo = c.Storage.OCI.Repository
		}
		if !set["oci-plain-http"] {
			oci.plainHTTP = c.Storage.OCI.PlainHTTP
		}
		if c.Storage.OCI.AuthFile != "" && !set["oci-auth-file"] {
			oci.authFile = c.Storage.OCI.AuthFile
		}
	}
}

func joinCSV(ss []string) string {
	var out strings.Builder
	for i, s := range ss {
		if i > 0 {
			out.WriteString(",")
		}
		out.WriteString(s)
	}
	return out.String()
}
