package openbao

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// DefaultSATokenFile is where the kubelet projects a pod's ServiceAccount token.
const DefaultSATokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// renewSkew is how long before expiry the source logs in again, so a request never races the TTL.
const renewSkew = 90 * time.Second

// K8sAuthConfig configures Kubernetes-auth login to OpenBao (the auth/<path>/login endpoint).
type K8sAuthConfig struct {
	Addr    string       // OpenBao base URL, e.g. http://openbao-internal.openbao.svc:8200
	Path    string       // auth mount path (default "kubernetes")
	Role    string       // OpenBao kubernetes role bound to this pod's ServiceAccount
	JWTFile string       // pod ServiceAccount token file (default DefaultSATokenFile)
	HTTP    *http.Client // override (tests); nil builds one with a timeout
}

// K8sTokenSource logs in to OpenBao with the pod's ServiceAccount JWT and caches the short-lived token the
// login returns, logging in again before it expires. It removes the long-lived token at rest: the only
// credential in the pod is the kubelet-rotated SA JWT (not an OpenBao credential on its own), and the OpenBao
// token lives in memory for minutes. The token carries the policy bound to the role (e.g. sign-only for one
// set of cel/sign/<role> paths), so compromise of the pod yields only that scope, for that short window.
// Safe for concurrent use.
type K8sTokenSource struct {
	cfg K8sAuthConfig
	hc  *http.Client
	mu  sync.Mutex
	tok string
	exp time.Time
}

// NewK8sTokenSource builds a source. It does not contact OpenBao until Token is first called (or call it
// once at startup to fail fast on a misconfigured role).
func NewK8sTokenSource(cfg K8sAuthConfig) *K8sTokenSource {
	if cfg.Path == "" {
		cfg.Path = "kubernetes"
	}
	if cfg.JWTFile == "" {
		cfg.JWTFile = DefaultSATokenFile
	}
	hc := cfg.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &K8sTokenSource{cfg: cfg, hc: hc}
}

// Token returns a valid OpenBao token, logging in again when the cached one is within renewSkew of expiry.
func (s *K8sTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok != "" && time.Until(s.exp) > renewSkew {
		return s.tok, nil
	}
	if err := s.login(ctx); err != nil {
		return "", err
	}
	return s.tok, nil
}

func (s *K8sTokenSource) login(ctx context.Context) error {
	jwt, err := os.ReadFile(s.cfg.JWTFile)
	if err != nil {
		return fmt.Errorf("read ServiceAccount token %s: %w", s.cfg.JWTFile, err)
	}
	body, _ := json.Marshal(map[string]string{"role": s.cfg.Role, "jwt": strings.TrimSpace(string(jwt))})
	url := strings.TrimRight(s.cfg.Addr, "/") + "/v1/auth/" + strings.Trim(s.cfg.Path, "/") + "/login"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.hc.Do(req)
	if err != nil {
		return fmt.Errorf("kubernetes login: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("kubernetes login (role %q): status %d: %s", s.cfg.Role, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("kubernetes login: parse response: %w", err)
	}
	if out.Auth.ClientToken == "" {
		return fmt.Errorf("kubernetes login: empty token in response")
	}
	s.tok = out.Auth.ClientToken
	ttl := time.Duration(out.Auth.LeaseDuration) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	s.exp = time.Now().Add(ttl)
	return nil
}
