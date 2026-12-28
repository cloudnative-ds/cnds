package sysvolsync

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Paths served/pulled: the authority (PDC emulator) exposes its SYSVOL under these; replicas pull from them.
const (
	ManifestPath = "/sysvol/manifest" // GET -> JSON []Entry
	FilePath     = "/sysvol/file"     // GET ?path=<rel> -> raw bytes
	WatchPath    = "/sysvol/watch"    // GET ?since=<gen> -> JSON {gen} (long-poll: blocks until gen differs)
)

// watchTimeout bounds a long-poll: when nothing changes, the authority answers after this delay so the
// replica still runs a full pull about once a minute — the net that catches anything the event stream
// missed (writes during a restart, inotify overflow). Kept under the client's request timeout.
const watchTimeout = 55 * time.Second

// Handler serves the SYSVOL tree rooted at root (read-only). It is mounted on the agent's mutually
// authenticated sync server, so only peer DCs of the same domain (holding a cert from the domain CA) reach
// it. `file` rejects any path that escapes root; `watch` long-polls on n until the generation advances.
func Handler(root string, n *Notifier) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+ManifestPath, func(w http.ResponseWriter, _ *http.Request) {
		entries, err := Manifest(root)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(entries)
	})
	mux.HandleFunc("GET "+WatchPath, func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
		ctx, cancel := context.WithTimeout(r.Context(), watchTimeout)
		defer cancel()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]uint64{"gen": n.Wait(ctx, since)})
	})
	mux.HandleFunc("GET "+FilePath, func(w http.ResponseWriter, r *http.Request) {
		rel := r.URL.Query().Get("path")
		full, ok := safeJoin(root, rel)
		if !ok {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		f, err := os.Open(full)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		defer func() { _ = f.Close() }()
		_, _ = io.Copy(w, f)
	})
	return mux
}

// safeJoin joins root and a slash-relative path, refusing anything that climbs out of root.
func safeJoin(root, rel string) (string, bool) {
	clean := path.Clean("/" + rel)
	full := filepath.Join(root, filepath.FromSlash(clean))
	if full != root && !strings.HasPrefix(full, root+string(os.PathSeparator)) {
		return "", false
	}
	return full, true
}

// Client pulls a remote SYSVOL over a mutually authenticated HTTPS connection.
type Client struct {
	base string
	http *http.Client
}

// NewClient dials baseURL (e.g. https://dc-0.realm:port) presenting cert/key and trusting caFile, and
// verifying the server certificate against the same CA.
func NewClient(baseURL, certFile, keyFile, caFile string) (*Client, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no CA certificate in %s", caFile)
	}
	return &Client{
		base: strings.TrimRight(baseURL, "/"),
		http: &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cert}, RootCAs: pool, MinVersion: tls.VersionTLS12,
			}},
		},
	}, nil
}

func (c *Client) manifest(ctx context.Context) ([]Entry, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.base+ManifestPath, nil)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest: %s", resp.Status)
	}
	var entries []Entry
	return entries, json.NewDecoder(resp.Body).Decode(&entries)
}

func (c *Client) file(ctx context.Context, rel string) ([]byte, error) {
	u := c.base + FilePath + "?path=" + url.QueryEscape(rel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("file %s: %s", rel, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

// Pull makes the local SYSVOL at root match the authority reachable through c. It is a no-op when already in
// sync. Returns the number of files written and removed.
func (c *Client) Pull(ctx context.Context, root string) (written, removed int, err error) {
	want, err := c.manifest(ctx)
	if err != nil {
		return 0, 0, err
	}
	have, err := Manifest(root)
	if err != nil {
		return 0, 0, err
	}
	fetch, remove := Diff(have, want)
	if len(fetch) == 0 && len(remove) == 0 {
		return 0, 0, nil
	}
	if err := Apply(root, fetch, remove, func(p string) ([]byte, error) { return c.file(ctx, p) }); err != nil {
		return 0, 0, err
	}
	return len(fetch), len(remove), nil
}

// Watch long-polls the authority: it blocks until the authority's SYSVOL generation differs from since
// (a change) or the server-side timeout elapses, then returns the current generation. The caller pulls
// after every return — on a change it reacts at once, on a timeout it runs the periodic full check.
func (c *Client) Watch(ctx context.Context, since uint64) (uint64, error) {
	u := c.base + WatchPath + "?since=" + strconv.FormatUint(since, 10)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("watch: %s", resp.Status)
	}
	var out struct {
		Gen uint64 `json:"gen"`
	}
	return out.Gen, json.NewDecoder(resp.Body).Decode(&out)
}

// ServerTLSConfig builds the mutual-TLS config for the authority's sync server: present cert/key, require and
// verify a client certificate against caFile (a peer DC of the same domain).
func ServerTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no CA certificate in %s", caFile)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}, nil
}
