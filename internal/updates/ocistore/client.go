// Package ocistore is the transport for the "updates-from-OCI-registry" store, backed by oras-go/v2 (the
// artifacts-native OCI library — daemonless, like skopeo/oc-mirror but for arbitrary artifacts rather than
// container images). The mirror pushes each update as an OCI artifact under a repository; the server pulls
// manifests (cheap: annotations carry our metadata) and serves content blobs by HTTP Range straight from the
// registry. oras-go brings robust auth (docker-config/token), retries and chunked uploads; the one thing it
// does not expose is HTTP Range on a blob fetch, so GetBlobRange issues that one request through oras-go's
// own auth client (reusing its token handling).
package ocistore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	godigest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"
)

// Config addresses one repository in a registry.
type Config struct {
	// Repository is "<registry>/<path>", e.g. "ghcr.io/example-org/updates/corp".
	Repository string
	Username   string
	Password   string
	PlainHTTP  bool   // use http:// instead of https://
	CACert     []byte // extra CA roots (PEM) to trust for the registry TLS — for a private-CA (airgap) registry
	CACertPath string // if set, the CA is re-read from this file on every connection (hot-reload of a mounted ConfigMap — a rotated registry CA takes effect without restarting the process). Takes precedence over CACert.
}

// Client talks to one repository via oras-go.
type Client struct {
	repo   *remote.Repository
	auth   *auth.Client
	scheme string
	host   string
	path   string
}

// New prepares an oras-go-backed client for the repository.
func New(cfg Config) (*Client, error) {
	ref := strings.TrimPrefix(strings.TrimPrefix(cfg.Repository, "https://"), "http://")
	repo, err := remote.NewRepository(ref)
	if err != nil {
		return nil, fmt.Errorf("repository %q: %w", cfg.Repository, err)
	}
	repo.PlainHTTP = cfg.PlainHTTP
	ac := &auth.Client{
		Client: retry.DefaultClient, // timeouts + retry/backoff (fixes the old no-timeout hang)
		Cache:  auth.NewCache(),
	}
	switch {
	case cfg.CACertPath != "":
		// Hot-reload: re-read the CA from the mounted file on every connection, so rotating the ConfigMap
		// takes effect WITHOUT restarting the process.
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = dynamicCATLS(cfg.CACertPath)
		ac.Client = &http.Client{Transport: retry.NewTransport(tr)}
	case len(cfg.CACert) > 0:
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(cfg.CACert) {
			return nil, fmt.Errorf("no valid certificate in CACert")
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
		ac.Client = &http.Client{Transport: retry.NewTransport(tr)} // keep retry/backoff, add the private CA
	}
	if cfg.Username != "" || cfg.Password != "" {
		ac.Credential = auth.StaticCredential(repo.Reference.Registry, auth.Credential{Username: cfg.Username, Password: cfg.Password})
	}
	repo.Client = ac
	scheme := "https"
	if cfg.PlainHTTP {
		scheme = "http"
	}
	return &Client{repo: repo, auth: ac, scheme: scheme, host: repo.Reference.Registry, path: repo.Reference.Repository}, nil
}

// Repository returns the "<registry>/<path>" this client targets.
func (c *Client) Repository() string { return c.host + "/" + c.path }

// PushBlob uploads data as a blob (oras handles chunked upload) and returns its digest. Idempotent: an existing
// blob is a no-op.
func (c *Client) PushBlob(ctx context.Context, data []byte) (string, error) {
	desc := content.NewDescriptorFromBytes("application/octet-stream", data)
	// Retry the whole push on a transient session loss: a registry can drop an in-flight blob-upload session
	// (a finalize PUT racing a session GC/retry -> 404 "blob upload unknown"), which oras does not retry, so
	// one blip would otherwise fail an entire multi-hundred-update sync. data is in memory, so re-reading is
	// free; the push is content-addressed + idempotent (an already-present blob = success).
	err := withRetry(ctx, func() error {
		if err := c.repo.Blobs().Push(ctx, desc, bytes.NewReader(data)); err != nil && !errors.Is(err, errdef.ErrAlreadyExists) {
			return err
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return desc.Digest.String(), nil
}

// PushBlobStreaming uploads a blob of KNOWN size but UNKNOWN digest by true streaming: the OCI chunked-upload
// dance (POST a session, PATCH the bytes, PUT with the digest) over oras-go's auth client, computing sha256 on
// the fly as the bytes flow (io.TeeReader). Nothing is buffered, nothing is staged to disk, nothing is gzipped
// — the exact raw payload lands in the registry. Returns the computed "sha256:..." digest. size comes from the
// Microsoft metadata (Content-Length); the digest is not needed up front (MS only gives a sha1).
func (c *Client) PushBlobStreaming(ctx context.Context, size int64, r io.Reader) (string, error) {
	// 1. Start an upload session.
	start := fmt.Sprintf("%s://%s/v2/%s/blobs/uploads/", c.scheme, c.host, c.path)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, start, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.auth.Do(req)
	if err != nil {
		return "", err
	}
	loc := resp.Header.Get("Location")
	code := resp.StatusCode
	_ = resp.Body.Close()
	if code != http.StatusAccepted || loc == "" {
		return "", fmt.Errorf("start upload: HTTP %d (loc=%q)", code, loc)
	}

	// 2. Stream the payload in one chunk, hashing as it flows.
	h := sha256.New()
	patch, err := http.NewRequestWithContext(ctx, http.MethodPatch, c.absURL(loc), io.TeeReader(r, h))
	if err != nil {
		return "", err
	}
	patch.Header.Set("Content-Type", "application/octet-stream")
	if size > 0 {
		patch.ContentLength = size
		patch.Header.Set("Content-Range", fmt.Sprintf("0-%d", size-1))
	} else {
		patch.ContentLength = -1 // unknown -> chunked transfer encoding
	}
	presp, err := c.auth.Do(patch)
	if err != nil {
		return "", err
	}
	loc2 := presp.Header.Get("Location")
	pcode := presp.StatusCode
	_ = presp.Body.Close()
	if pcode != http.StatusAccepted || loc2 == "" {
		return "", fmt.Errorf("upload chunk: HTTP %d (loc=%q)", pcode, loc2)
	}
	digest := fmt.Sprintf("sha256:%x", h.Sum(nil))

	// 3. Commit with the computed digest.
	sep := "?"
	if strings.Contains(loc2, "?") {
		sep = "&"
	}
	put, err := http.NewRequestWithContext(ctx, http.MethodPut, c.absURL(loc2)+sep+"digest="+digest, nil)
	if err != nil {
		return "", err
	}
	cresp, err := c.auth.Do(put)
	if err != nil {
		return "", err
	}
	ccode := cresp.StatusCode
	_ = cresp.Body.Close()
	if ccode != http.StatusCreated && ccode != http.StatusOK {
		return "", fmt.Errorf("commit blob: HTTP %d", ccode)
	}
	return digest, nil
}

// absURL resolves a registry Location header (relative or absolute) against this client's scheme+host.
func (c *Client) absURL(loc string) string {
	if strings.HasPrefix(loc, "http://") || strings.HasPrefix(loc, "https://") {
		return loc
	}
	return fmt.Sprintf("%s://%s%s", c.scheme, c.host, loc)
}

// withRetry re-attempts an idempotent, content-addressed push a few times with backoff. Registries can
// transiently lose a blob-upload session (a finalize PUT racing a session GC, or a request retried after a
// lost response -> 404 "blob upload unknown"), which oras does not retry; without this, one blip over a
// several-hundred-artifact sync fails the whole run. Re-running from a fresh session is safe because the
// ops are idempotent (an already-present blob/manifest returns ErrAlreadyExists, treated as success).
func withRetry(ctx context.Context, op func() error) error {
	var err error
	for attempt := range 5 {
		if err = op(); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		time.Sleep(time.Duration(attempt+1) * 500 * time.Millisecond)
	}
	return err
}

// BlobExists reports whether a blob is already present.
func (c *Client) BlobExists(ctx context.Context, digest string) (bool, error) {
	d, err := godigest.Parse(digest)
	if err != nil {
		return false, err
	}
	return c.repo.Blobs().Exists(ctx, ocispec.Descriptor{Digest: d})
}

// PushManifest pushes a manifest and tags it with ref (a GUID tag, in our usage).
func (c *Client) PushManifest(ctx context.Context, ref string, manifest []byte, mediaType string) error {
	desc := content.NewDescriptorFromBytes(mediaType, manifest)
	return withRetry(ctx, func() error {
		if err := c.repo.Manifests().Push(ctx, desc, bytes.NewReader(manifest)); err != nil && !errors.Is(err, errdef.ErrAlreadyExists) {
			return fmt.Errorf("push manifest %s: %w", ref, err)
		}
		if err := c.repo.Tag(ctx, desc, ref); err != nil {
			return fmt.Errorf("tag manifest %s: %w", ref, err)
		}
		return nil
	})
}

// GetManifest fetches a manifest by tag or digest.
func (c *Client) GetManifest(ctx context.Context, ref string) ([]byte, error) {
	_, rc, err := c.repo.FetchReference(ctx, ref)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

// SignatureReferrer reports whether ref (a tag or digest) carries a cosign signature attached as an OCI 1.1
// referrer, and returns ref's resolved manifest digest. The operator uses it to surface in status that the
// published catalog is signed (and with which digest), without needing the public key. Goes through oras-go's
// Referrers API, so it uses the same auth/token path as every other call.
func (c *Client) SignatureReferrer(ctx context.Context, ref string) (digest string, signed bool, err error) {
	desc, err := c.repo.Resolve(ctx, ref)
	if err != nil {
		return "", false, err
	}
	err = c.repo.Referrers(ctx, desc, "", func(refs []ocispec.Descriptor) error {
		for _, r := range refs {
			if strings.Contains(strings.ToLower(r.ArtifactType), "cosign") {
				signed = true
			}
		}
		return nil
	})
	return desc.Digest.String(), signed, err
}

// GetBlobRange fetches a blob, optionally a byte range (rangeHdr like "bytes=0-1023"). The caller closes body.
// Returns the body, HTTP status, Content-Range and Content-Length so the server can relay a 206 to the client.
// oras-go has no Range API, so this goes through its auth client directly (keeping one auth/token path).
func (c *Client) GetBlobRange(ctx context.Context, digest, rangeHdr string) (io.ReadCloser, int, string, int64, error) {
	u := fmt.Sprintf("%s://%s/v2/%s/blobs/%s", c.scheme, c.host, c.path, digest)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, "", 0, err
	}
	if rangeHdr != "" {
		req.Header.Set("Range", rangeHdr)
	}
	resp, err := c.auth.Do(req)
	if err != nil {
		return nil, 0, "", 0, err
	}
	return resp.Body, resp.StatusCode, resp.Header.Get("Content-Range"), resp.ContentLength, nil
}

// FetchConfigBlob fetches the config blob of the artifact tagged ref (used to read the catalog artifact in one
// manifest + one blob fetch). Returns the raw config bytes.
func (c *Client) FetchConfigBlob(ctx context.Context, ref string) ([]byte, error) {
	manB, err := c.GetManifest(ctx, ref)
	if err != nil {
		return nil, err
	}
	man, err := ParseManifest(manB)
	if err != nil {
		return nil, err
	}
	if man.Config.Digest == "" {
		return nil, fmt.Errorf("artifact %s has no config blob", ref)
	}
	body, _, _, _, err := c.GetBlobRange(ctx, man.Config.Digest, "")
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	return io.ReadAll(body)
}

// ListTags lists the repository's tags.
func (c *Client) ListTags(ctx context.Context) ([]string, error) {
	var tags []string
	if err := c.repo.Tags(ctx, "", func(page []string) error {
		tags = append(tags, page...)
		return nil
	}); err != nil {
		return nil, err
	}
	return tags, nil
}

// dynamicCATLS returns a TLS config whose trusted roots are re-read from caPath on EVERY connection, so a
// rotated CA (a mounted ConfigMap updated in place) takes effect without restarting the process. The default
// verification uses a fixed pool captured at handshake-config time, so it is disabled and redone manually here
// against the current file. A read error or an empty file falls back to the system roots.
func dynamicCATLS(caPath string) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // #nosec G402 -- not insecure: re-verified against the current CA file in VerifyConnection below
		VerifyConnection: func(cs tls.ConnectionState) error {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			if pem, err := os.ReadFile(caPath); err == nil {
				pool.AppendCertsFromPEM(pem)
			}
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("tls: no peer certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, DNSName: cs.ServerName, Intermediates: inter})
			return err
		},
	}
}

// Digest returns the "sha256:<hex>" digest of data.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("sha256:%x", sum)
}
