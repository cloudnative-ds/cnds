// Package updates is a faithful, Linux-hosted Windows-update client-facing server (the CNDS update server): it speaks the
// MS-WUSP SOAP the Windows Update Agent expects (GetConfig/GetCookie/RegisterComputer/SyncUpdates/
// GetExtendedUpdateInfo) and serves update metadata + signed content so an airgapped Windows client can scan,
// download and install real Microsoft updates without Windows Server Update Services. The offer engine (mustore + muoffer) is
// a faithful port of Microsoft's update-server-server-sync (UpdateXmlTransformer, ClientSync_Software).
package updates

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cloudnative-ds/cnds/internal/updates/ocistore"
	s3store "github.com/cloudnative-ds/cnds/internal/updates/s3"
	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// loadApprovals reads the approval policy from the mounted ConfigMap file. An empty path or an absent file
// means the store is unmanaged (no approvals) and everything is offered (legacy); a malformed file is an error.
func loadApprovals(path string) (*store.Approvals, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return store.UnmarshalApprovals(data)
}

//go:embed resources/*.xml
var resources embed.FS

// Config drives a Server. StoreDir (the upsync metadata index) is required; FullMetaDir supplies the real CBS
// applicability metadata the index omits; ContentDir holds the signed payloads served under /content/.
type Config struct {
	SelfURL           string           // base URL clients use for content links (e.g. http://<lb>:8530)
	MetricsAddr       string           // listen address for /metrics + /_status (plain HTTP, e.g. :9100); empty disables it
	StoreDir          string           // upsync metadata store (identities/types/indexes + core XML)
	FullMetaDir       string           // full-metadata dump with real CbsData/applicability (optional but needed for CBS)
	ContentDir        string           // directory of signed payload files served by basename under /content/ (local store)
	S3                *s3store.Store   // when set, serve the native store + content from this S3 transit bucket (airgap mode)
	OCI               *ocistore.Client // when set, read the catalog + serve content from this OCI registry (airgap mode)
	LeafGUIDs         []string         // when set, offer exactly these software leaves (expanded to their bundle parent/children)
	LeafLimit         int              // cap on software leaves offered (0 = all)
	IncludeSuperseded bool             // also offer superseded leaves (needed for a client below the servicing checkpoint)
	BiggestFirst      bool             // offer the largest leaves first instead of the smallest
	ApprovalsPath     string           // path to approvals.json (mounted ConfigMap); empty/absent = unmanaged (offer all)
	Signature         *SignatureStatus // catalog signature verification result (set by main after the startup check); surfaced in /_status
	CatalogDigest     string           // _catalog manifest digest being served (OCI), set regardless of signing; surfaced in /_status for freshness
}

// Server serves MS-WUSP to Windows Update Agents.
type Server struct {
	cfg        Config
	sess       *session
	offer      *muOffer
	metrics    *updateMetrics
	ociContent map[string]string // OCI mode: payload filename -> content blob digest (for /content/ Range-proxy)
	catalogErr string            // non-empty when the _catalog is present but unreadable/unsupported (OCI mode) — surfaced in /_status so the operator flags the server Degraded instead of silently serving a partial offer
	content    struct {
		bytes     []byte
		name      string
		sha1B64   string
		sha256B64 string
	}
}

// NewServer loads the metadata store, builds the faithful offer, and prepares the SOAP session templates.
func NewServer(cfg Config) (*Server, error) {
	s := &Server{cfg: cfg, metrics: newUpdateMetrics()}
	s.initContent()

	// The offer engine reads a few package-level knobs; set them from the config for this process.
	fullMetaDirFlag = cfg.FullMetaDir
	includeSupersededFlag = cfg.IncludeSuperseded
	leafLimitFlag = cfg.LeafLimit
	leafBiggestFirst = cfg.BiggestFirst
	leafGUIDsFlag = cfg.LeafGUIDs

	var mustore *MUStore
	var err error
	switch {
	case cfg.OCI != nil:
		// Airgap mode: read the catalog from an OCI registry (manifests' annotations), serve blobs by Range.
		mustore, s.ociContent, s.catalogErr, err = loadOCIStore(context.Background(), cfg.OCI)
	case cfg.S3 != nil:
		// Airgap mode: read the native store (index.json + meta blobs) from the S3 transit bucket.
		mustore, err = loadNativeStore(context.Background(), cfg.S3)
	default:
		mustore, err = loadMUStore(cfg.StoreDir)
	}
	if err != nil {
		return nil, err
	}
	approvals, err := loadApprovals(cfg.ApprovalsPath)
	if err != nil {
		return nil, err
	}
	s.offer = newMUOffer(mustore, cfg.SelfURL, approvals)
	log.Printf("update offer (native=%v): softwareLeaves=%d roots=%d nonLeaves=%d entries=%d managed=%v",
		mustore.native, len(s.offer.softLeaves), len(s.offer.rootGUIDs), len(s.offer.nonLeafGUIDs), len(mustore.indexByGUID), approvals != nil)
	s.sess = s.newSession(cfg.SelfURL)
	return s, nil
}

// OfferedLeaves reports the software-leaf GUIDs the server currently offers (for status).
func (s *Server) OfferedLeaves() []string { return append([]string(nil), s.offer.softLeaves...) }

func (s *Server) initContent() {
	s.content.name = "cnds-update.exe"
	s.content.bytes = make([]byte, 4096)
	rand.Read(s.content.bytes)
	h1 := sha1.Sum(s.content.bytes)
	h256 := sha256.Sum256(s.content.bytes)
	s.content.sha1B64 = base64.StdEncoding.EncodeToString(h1[:])
	s.content.sha256B64 = base64.StdEncoding.EncodeToString(h256[:])
}

func mustTmpl(name string) string {
	b, err := resources.ReadFile("resources/" + name)
	if err != nil {
		log.Fatalf("template %s: %v", name, err)
	}
	return string(b)
}

type session struct {
	getConfig, getCookie, getAuthCookie string
	syncUpdates, syncEmpty, extInfo     string
	registerComputer, reportBatch       string
}

func (s *Server) newSession(selfURL string) *session {
	cb := make([]byte, 47)
	rand.Read(cb)
	cookie := base64.StdEncoding.EncodeToString(cb)
	now := time.Now()
	expire := now.Add(24 * time.Hour).Format("2006-01-02T15:04:05")
	lastChange := now.Add(-72 * time.Hour).Format("2006-01-02T15:04:05")
	itoa := strconv.Itoa
	u1, u2 := newUUID(), newUUID()

	sess := &session{}
	sess.getConfig = fill(mustTmpl("get-config.xml"), map[string]string{"lastChange": lastChange})
	sess.getCookie = fill(mustTmpl("get-cookie.xml"), map[string]string{"expire": expire, "cookie": cookie})
	sess.getAuthCookie = fill(mustTmpl("get-authorization-cookie.xml"), map[string]string{"cookie": cookie})
	sess.syncUpdates = fill(mustTmpl("sync-updates.xml"), map[string]string{
		"revision_id1": "900001", "revision_id2": "900002",
		"deployment_id1": "80001", "deployment_id2": "80002",
		"uuid1": u1, "uuid2": u2,
		"expire": expire, "cookie": cookie, "last_change": lastChange,
	})
	sess.syncEmpty = fill(mustTmpl("sync-updates-empty.xml"), map[string]string{"expire": expire, "cookie": cookie})
	sess.registerComputer = normalize(mustTmpl("register-computer.xml"))
	sess.reportBatch = normalize(mustTmpl("report-event-batch.xml"))
	sess.extInfo = fill(mustTmpl("get-extended-update-info.xml"), map[string]string{
		"revision_id1": "900001", "revision_id2": "900002",
		"sha1": s.content.sha1B64, "sha256": s.content.sha256B64,
		"filename": s.content.name, "file_size": itoa(len(s.content.bytes)),
		"command": "/c exit 0", "url": selfURL + "/content/" + s.content.name,
		"kb_number": "5000000", "kb_title": "CNDS Test Update (KB5000000)",
	})
	return sess
}

func soapAction(h string) string {
	a := strings.Trim(h, `"`)
	if i := strings.LastIndex(a, "/"); i >= 0 {
		a = a[i+1:]
	}
	return a
}

func (s *Server) writeXML(w http.ResponseWriter, body string) {
	h := w.Header()
	h.Set("Cache-Control", "private")
	h.Set("Content-Type", "text/xml; charset=utf-8")
	h.Set("Server", "Microsoft-IIS/10.0")
	h.Set("X-AspNet-Version", "4.0.30319")
	h.Set("X-Powered-By", "ASP.NET")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, body)
}

// maxSOAPBody caps a client's SOAP request body. The MS-WUSP endpoints are client-facing and unauthenticated;
// an unbounded io.ReadAll (+ the regex scan of the body in muoffer) is a memory/CPU DoS for any network client
// (W-01). Legitimate SyncUpdates/ExtendedUpdateInfo bodies are well under this.
const maxSOAPBody = 8 << 20 // 8 MiB

func (s *Server) soap(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSOAPBody))
	if err != nil {
		log.Printf("%s  SOAP body rejected (>%d bytes or read error): %v", r.RemoteAddr, maxSOAPBody, err)
		http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
		return
	}
	act := soapAction(r.Header.Get("SOAPAction"))
	var resp string
	switch act {
	case "GetConfig":
		resp = s.sess.getConfig
	case "GetCookie":
		resp = s.sess.getCookie
	case "GetAuthorizationCookie":
		resp = s.sess.getAuthCookie
	case "RegisterComputer":
		resp = s.sess.registerComputer
	case "SyncUpdates":
		s.metrics.syncRequests.Add(1)
		s.metrics.recordClient(remoteHost(r))
		if strings.Contains(string(body), "SystemSpec") {
			resp = s.sess.syncEmpty // driver sync
		} else {
			resp = s.offer.SyncUpdates(string(body))
		}
	case "GetExtendedUpdateInfo":
		s.metrics.extRequests.Add(1)
		resp = s.offer.ExtendedUpdateInfo(string(body))
	case "ReportEventBatch":
		resp = s.sess.reportBatch
	default:
		log.Printf("%s  UNHANDLED SOAPAction=%q", r.RemoteAddr, r.Header.Get("SOAPAction"))
		http.Error(w, "unhandled", http.StatusInternalServerError)
		return
	}
	log.Printf("%s  %s  (%d bytes in, %d out)", r.RemoteAddr, act, len(body), len(resp))
	s.writeXML(w, resp)
}

func (s *Server) content_(w http.ResponseWriter, r *http.Request) {
	log.Printf("%s  content %s %s", r.RemoteAddr, r.Method, r.URL.Path)
	s.metrics.contentRequests.Add(1)
	cw := &countingWriter{ResponseWriter: w}
	cw.Header().Set("Content-Type", "application/octet-stream")
	defer func() { s.metrics.contentBytes.Add(cw.n) }()
	name := filepath.Base(r.URL.Path)
	// Airgap mode (OCI): Range-proxy the payload blob straight from the registry, relaying the client's Range.
	if s.cfg.OCI != nil {
		digest := s.ociContent[name]
		if digest == "" {
			http.Error(cw, "not found", http.StatusNotFound)
			return
		}
		body, status, crange, clen, err := s.cfg.OCI.GetBlobRange(r.Context(), digest, r.Header.Get("Range"))
		if err != nil {
			http.Error(cw, "not found", http.StatusNotFound)
			return
		}
		defer func() { _ = body.Close() }()
		cw.Header().Set("Accept-Ranges", "bytes")
		if crange != "" {
			cw.Header().Set("Content-Range", crange)
		}
		if clen >= 0 {
			cw.Header().Set("Content-Length", strconv.FormatInt(clen, 10))
		}
		if status == http.StatusPartialContent {
			cw.WriteHeader(http.StatusPartialContent)
		}
		_, _ = io.Copy(cw, body)
		return
	}
	// Airgap mode: stream the payload from the S3 transit bucket, relaying the client's Range (BITS).
	if s.cfg.S3 != nil {
		body, clen, crange, err := s.cfg.S3.GetRange(r.Context(), "content/"+name, r.Header.Get("Range"))
		if err != nil {
			http.Error(cw, "not found", http.StatusNotFound)
			return
		}
		defer func() { _ = body.Close() }()
		cw.Header().Set("Accept-Ranges", "bytes")
		if crange != "" {
			cw.Header().Set("Content-Range", crange)
		}
		if clen >= 0 {
			cw.Header().Set("Content-Length", strconv.FormatInt(clen, 10))
		}
		if r.Header.Get("Range") != "" && crange != "" {
			cw.WriteHeader(http.StatusPartialContent)
		}
		_, _ = io.Copy(cw, body)
		return
	}
	// Local store: serve the actual signed file by basename from ContentDir (streamed from disk, Range-capable).
	if s.cfg.ContentDir != "" {
		name := filepath.Base(r.URL.Path)
		p := filepath.Join(s.cfg.ContentDir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			http.ServeFile(cw, r, p)
			return
		}
	}
	http.ServeContent(cw, r, s.content.name, time.Now(), bytes.NewReader(s.content.bytes))
}

// countingWriter counts the bytes written to the response (for the content-bytes metric).
type countingWriter struct {
	http.ResponseWriter
	n int64
}

func (c *countingWriter) Write(b []byte) (int, error) {
	n, err := c.ResponseWriter.Write(b)
	c.n += int64(n)
	return n, err
}

// remoteHost is the client's address without the port, used as a client identity for the contact counter.
func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Handler returns the HTTP handler exposing the MS-WUSP endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ClientWebService/client.asmx", s.soap)
	mux.HandleFunc("/SimpleAuthWebService/SimpleAuth.asmx", s.soap)
	mux.HandleFunc("/content/", s.content_)
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

// Run serves the client-facing MS-WUSP endpoints on addr, and (when MetricsAddr is set) /metrics + /_status on a
// separate plain-HTTP port, until the context is cancelled.
func (s *Server) Run(ctx context.Context, addr string) error {
	srv := &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	var metricsSrv *http.Server
	if s.cfg.MetricsAddr != "" {
		metricsSrv = &http.Server{Addr: s.cfg.MetricsAddr, Handler: s.MetricsHandler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			log.Printf("update-server metrics on %s (/metrics, /_status)", s.cfg.MetricsAddr)
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("metrics listener: %v", err)
			}
		}()
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		if metricsSrv != nil {
			_ = metricsSrv.Shutdown(sctx)
		}
	}()
	log.Printf("update-server listening on %s (self=%s)", addr, s.cfg.SelfURL)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
