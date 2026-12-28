package ocistore

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// CredsFromDockerConfig reads a kubernetes.io/dockerconfigjson file and returns the username/password for the
// registry hosting `repository` (its first path segment). It tolerates http(s):// prefixes and trailing
// /v1 or /v2 on the auths keys, and accepts either explicit username/password fields or a base64 "auth".
func CredsFromDockerConfig(path, repository string) (string, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	return CredsFromDockerConfigBytes(data, repository)
}

// CredsFromDockerConfigBytes is CredsFromDockerConfig over raw dockerconfigjson bytes (e.g. a Secret's
// .dockerconfigjson), for callers that hold the content rather than a file path.
func CredsFromDockerConfigBytes(data []byte, repository string) (string, string, error) {
	var cfg struct {
		Auths map[string]struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Auth     string `json:"auth"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", "", fmt.Errorf("parse dockerconfigjson: %w", err)
	}
	host := repository
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	for reg, a := range cfg.Auths {
		r := strings.TrimPrefix(strings.TrimPrefix(reg, "https://"), "http://")
		r = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(r, "/"), "/v2"), "/v1")
		if r != host && !strings.HasPrefix(r, host+"/") {
			continue
		}
		if a.Username != "" {
			return a.Username, a.Password, nil
		}
		if a.Auth != "" {
			dec, err := base64.StdEncoding.DecodeString(a.Auth)
			if err != nil {
				return "", "", fmt.Errorf("decode auth for %s: %w", host, err)
			}
			if i := strings.IndexByte(string(dec), ':'); i >= 0 {
				return string(dec[:i]), string(dec[i+1:]), nil
			}
		}
	}
	return "", "", fmt.Errorf("no credentials for %s in dockerconfigjson", host)
}

// ResolveCreds returns registry credentials: from the dockerconfigjson at authFile when given, otherwise from
// the OCI_USERNAME/OCI_PASSWORD environment (empty = anonymous).
func ResolveCreds(authFile, repository string) (string, string, error) {
	if authFile != "" {
		return CredsFromDockerConfig(authFile, repository)
	}
	return os.Getenv("OCI_USERNAME"), os.Getenv("OCI_PASSWORD"), nil
}
