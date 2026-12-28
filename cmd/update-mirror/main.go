// update-mirror is the CNDS update mirror: the internet-zone half of the airgap pipeline. It mirrors update
// metadata + content from the Microsoft upstream update server (MS-WUSP/MS-WSUSSS) into a store, and publishes
// that store to an OCI registry so an isolated-zone update-server can serve airgapped Windows clients.
//
// Modeled on oc-mirror v2: the UpdateMirror CRD is the declarative intent (products/classifications/storage),
// the operator renders it into the environment, and this thin CLI runs it in one of a few modes:
//
//	update-mirror run       sync from Microsoft then push to the registry (the full pipeline; CronJob default)
//	update-mirror sync      Microsoft upstream -> store (metadata + content for the selection)
//	update-mirror push      store -> OCI registry (publish updates as artifacts)
//	update-mirror inspect   print the store index summary
//	update-mirror diag      troubleshooting: upstream auth handshake / S3 bucket selftest
//
// Config comes from the CRD via the environment (SYNCER_*, UPDATE_MIRROR_OCI_*, the OBC env); flags override.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/updates/attest"
	"github.com/cloudnative-ds/cnds/internal/updates/ocistore"
	"github.com/cloudnative-ds/cnds/internal/updates/s3"
	"github.com/cloudnative-ds/cnds/internal/updates/serversync"
	"github.com/cloudnative-ds/cnds/internal/updates/sink"
	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// splitCSV splits a comma-separated list, trimming spaces and dropping empties.
func splitCSV(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// openBucket opens the S3 transit/staging store from the OBC environment.
func openBucket() *s3.Store {
	cfg, err := s3.ConfigFromEnv()
	if err != nil {
		log.Fatalf("s3 config: %v", err)
	}
	bucket, err := s3.Open(cfg)
	if err != nil {
		log.Fatalf("s3 open: %v", err)
	}
	return bucket
}

// upstreamCfg is the "what to mirror" intent (the UpdateMirror CRD's upstream selection).
type upstreamCfg struct {
	root, caFile, accountID   string
	products, classifications string
	limit                     int
	resync                    bool
	keepSupersededFor         string // retention window, e.g. "90d"; empty = keep everything (no GC)
	channel                   string // lineage channel stamped into the catalog (provenance); empty = none
}

func bindUpstream(fs *flag.FlagSet) *upstreamCfg {
	c := &upstreamCfg{}
	fs.StringVar(&c.root, "upstream", env("SYNCER_UPSTREAM", serversync.DefaultUpstreamURI), "upstream update server root")
	fs.StringVar(&c.caFile, "ca-bundle", env("SYNCER_CA_BUNDLE", ""), "PEM bundle trusted for the upstream TLS; empty = system roots (the image bundles Microsoft Root CA 2011, so Microsoft verifies out of the box)")
	fs.StringVar(&c.accountID, "account-id", env("SYNCER_ACCOUNT_ID", ""), "downstream account id (any GUID; all accounts allowed)")
	fs.StringVar(&c.products, "products", env("SYNCER_PRODUCTS", ""), "comma-separated product titles to mirror (e.g. 'Microsoft Server operating system-21H2')")
	fs.StringVar(&c.classifications, "classifications", env("SYNCER_CLASSIFICATIONS", ""), "comma-separated classification titles (e.g. 'Security Updates,Critical Updates')")
	fs.IntVar(&c.limit, "limit", 0, "cap the number of items mirrored (0 = all), for bounded runs")
	fs.BoolVar(&c.resync, "resync-categories", false, "re-fetch the whole category catalog instead of reusing the cached one (needed when Microsoft adds products)")
	fs.StringVar(&c.keepSupersededFor, "keep-superseded-for", env("UPDATE_MIRROR_KEEP_SUPERSEDED_FOR", ""),
		"GC the payload of updates superseded longer ago than this (e.g. 90d, 12w, 720h; bare number = days); empty = keep everything")
	fs.StringVar(&c.channel, "update-channel", env("UPDATE_MIRROR_CHANNEL", ""),
		"lineage channel stamped into the published catalog (provenance); a server serving this store exposes it and can be checked against its own update-channel label")
	return c
}

// parseKeepSuperseded parses a retention window: a Go duration, or N{d|w|h} (bare number = days). Empty = 0 (no
// GC). Days/weeks are not Go-standard durations, so they are handled explicitly.
func parseKeepSuperseded(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	mult := 24 * time.Hour // bare number = days
	num := s
	switch {
	case strings.HasSuffix(s, "d"):
		num, mult = strings.TrimSuffix(s, "d"), 24*time.Hour
	case strings.HasSuffix(s, "w"):
		num, mult = strings.TrimSuffix(s, "w"), 7*24*time.Hour
	case strings.HasSuffix(s, "h"), strings.HasSuffix(s, "m"), strings.HasSuffix(s, "s"):
		d, err := time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("keep-superseded-for %q: %w", s, err)
		}
		return d, nil
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("keep-superseded-for %q: want a duration like 90d/12w/720h", s)
	}
	return time.Duration(n * float64(mult)), nil
}

// ociCfg is the registry target (the CRD's storage.oci).
type ociCfg struct {
	repo, authFile, caCertFile string
	plainHTTP                  bool
}

func bindOCI(fs *flag.FlagSet) *ociCfg {
	c := &ociCfg{}
	fs.StringVar(&c.repo, "oci-repository", env("UPDATE_MIRROR_OCI_REPOSITORY", ""), "OCI registry repository to publish updates to, e.g. icr.example.com/updates/corp")
	fs.BoolVar(&c.plainHTTP, "oci-plain-http", false, "talk to the OCI registry over plain HTTP")
	fs.StringVar(&c.authFile, "oci-auth-file", env("SYNCER_OCI_AUTH_FILE", ""), "path to a dockerconfigjson with registry credentials (else OCI_USERNAME/OCI_PASSWORD)")
	fs.StringVar(&c.caCertFile, "oci-cacert", env("UPDATE_MIRROR_OCI_CACERT", ""), "path to a CA bundle (PEM) to trust for the registry TLS (a private-CA/airgap registry)")
	return c
}

// caBundle reads the OCI CA bundle file, or nil if none configured.
func caBundle(path string) []byte {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("read oci-cacert %q: %v", path, err)
	}
	return b
}

// signCfg is the catalog-signing intent (the CRD's signing.keyRef). Empty = publish unsigned.
type signCfg struct {
	key string // cosign private-key ref: file path, env://VAR, or k8s://ns/secret
}

func bindSigning(fs *flag.FlagSet) *signCfg {
	c := &signCfg{}
	fs.StringVar(&c.key, "sign-key", env("UPDATE_MIRROR_SIGN_KEY", ""),
		"cosign private key ref (file path, env://VAR, k8s://ns/secret) to sign the published catalog as an OCI 1.1 referrer; empty = unsigned (passphrase via COSIGN_PASSWORD)")
	return c
}

// buildSink selects the destination from the config: a local directory, else an OCI registry, else the S3
// bucket (OBC env). The mirror writes DIRECTLY to whichever one — no backend is a transit for another.
func buildSink(oci *ociCfg, localDir string) (sink.Sink, error) {
	switch {
	case localDir != "":
		return sink.NewLocal(localDir), nil
	case oci.repo != "":
		user, pass, err := ocistore.ResolveCreds(oci.authFile, oci.repo)
		if err != nil {
			return nil, err
		}
		return sink.NewOCI(oci.repo, user, pass, oci.plainHTTP, caBundle(oci.caCertFile))
	default:
		return sink.NewS3(openBucket()), nil
	}
}

// cmdRun is the mirror: pull the selection from Microsoft and write it DIRECTLY to the chosen destination
// (S3 | OCI | local), one pass, content streamed from the CDN. This is what the operator CronJob invokes.
func cmdRun(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	up := bindUpstream(fs)
	oci := bindOCI(fs)
	sg := bindSigning(fs)
	localDir := fs.String("local-dir", env("UPDATE_MIRROR_LOCAL_DIR", ""), "write to this local directory instead of S3/OCI (client-only)")
	configPath := fs.String("config", env("UPDATE_MIRROR_CONFIG", ""), "declarative config file (default "+DefaultConfigPath+" if present); flags override it")
	_ = fs.Parse(args)

	// Declarative config (the GH-release / standalone intent): the file is the base, explicit flags override.
	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	applyConfig(cfg, set, up, oci, localDir)

	sk, err := buildSink(oci, *localDir)
	if err != nil {
		log.Fatalf("destination: %v", err)
	}
	defer func() { _ = sk.Close() }()
	c, err := serversync.NewClient(up.root, up.caFile, up.accountID)
	if err != nil {
		log.Fatalf("client: %v", err)
	}
	m := serversync.NewMirror(c)
	keep, err := parseKeepSuperseded(up.keepSupersededFor)
	if err != nil {
		log.Fatalf("retention: %v", err)
	}
	ix, err := m.MirrorToSink(ctx, sk, splitCSV(up.products), splitCSV(up.classifications), up.limit, keep, up.channel)
	if err != nil {
		log.Fatalf("mirror: %v", err)
	}

	// Sign the published catalog with cosign, as an OCI 1.1 referrer (the standard) — only meaningful for an OCI
	// registry destination (S3/local have no registry to attach a referrer to).
	if sg.key != "" {
		if oci.repo == "" {
			slog.Warn("sign-key set but destination is not an OCI registry; catalog published unsigned")
		} else {
			user, pass, err := ocistore.ResolveCreds(oci.authFile, oci.repo)
			if err != nil {
				log.Fatalf("sign: resolve registry creds: %v", err)
			}
			ref := strings.TrimRight(oci.repo, "/") + ":" + ocistore.CatalogTag
			reg := attest.Registry{Username: user, Password: pass, PlainHTTP: oci.plainHTTP, CACert: oci.caCertFile}
			if err := attest.Sign(ctx, ref, sg.key, []byte(os.Getenv("COSIGN_PASSWORD")), reg); err != nil {
				log.Fatalf("sign catalog: %v", err)
			}
			slog.Info("catalog signed (cosign, OCI 1.1 referrer)", "ref", ref)
		}
	}

	// Report the run summary into UpdateMirror.status.lastRun. The Job writes it (it produced these numbers and
	// holds the destination creds), so the operator never reads the destination registry/S3 — no secrets:get.
	catalogDigest, signed := resolveCatalogSignature(ctx, oci)
	publishRunSummary(ctx, ix, catalogDigest, signed)
}

// resolveCatalogSignature resolves the published catalog's digest and whether it carries a cosign signature
// referrer, straight from the registry the Job just wrote (the Job holds the creds). Empty for a non-OCI
// destination or on any read error — the summary just omits the signature fields.
func resolveCatalogSignature(ctx context.Context, oci *ociCfg) (digest string, signed bool) {
	if oci.repo == "" {
		return "", false
	}
	user, pass, err := ocistore.ResolveCreds(oci.authFile, oci.repo)
	if err != nil {
		return "", false
	}
	cl, err := ocistore.New(ocistore.Config{Repository: oci.repo, Username: user, Password: pass, PlainHTTP: oci.plainHTTP, CACertPath: oci.caCertFile})
	if err != nil {
		return "", false
	}
	d, s, err := cl.SignatureReferrer(ctx, ocistore.CatalogTag)
	if err != nil {
		return "", false
	}
	return d, s
}

// publishRunSummary writes the run summary into UpdateMirror.status.lastRun via a merge patch on the status
// subresource, using the Job's own ServiceAccount (scoped to updatemirrors/status: patch in its namespace).
// Best-effort: without the CR coordinates (UPDATE_MIRROR_NAME / POD_NAMESPACE, set by the operator on the
// CronJob) this is a standalone run with no CR to report into, so it just returns. The operator never sets
// status.lastRun, so its own Status().Update preserves what we write here (resourceVersion guards races).
func publishRunSummary(ctx context.Context, ix *store.Index, catalogDigest string, signed bool) {
	name, ns := os.Getenv("UPDATE_MIRROR_NAME"), os.Getenv("POD_NAMESPACE")
	if name == "" || ns == "" {
		slog.Info("run summary: no UpdateMirror CR coordinates (UPDATE_MIRROR_NAME/POD_NAMESPACE), skipping status report")
		return
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		slog.Warn("run summary: no in-cluster config", "err", err)
		return
	}
	scheme := runtime.NewScheme()
	if err := sambav1.AddToScheme(scheme); err != nil {
		slog.Warn("run summary: scheme", "err", err)
		return
	}
	cl, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		slog.Warn("run summary: client", "err", err)
		return
	}
	software := 0
	for i := range ix.Entries {
		if ix.Entries[i].Type == "Software" {
			software++
		}
	}
	syncedAt := metav1.NewTime(ix.SyncedAt)
	lastRun := sambav1.UpdateMirrorRun{
		SyncedAt:        &syncedAt,
		Mode:            ix.LastRunMode,
		Entries:         int32(len(ix.Entries)),
		SoftwareUpdates: int32(software),
		DeltaCategories: int32(ix.DeltaCategories),
		DeltaUpdates:    int32(ix.DeltaUpdates),
		ContentBytes:    ix.ContentBytes,
		Channel:         ix.Channel,
	}
	if catalogDigest != "" {
		lastRun.CatalogDigest = catalogDigest
		if signed {
			lastRun.SignedDigest = catalogDigest
			now := metav1.Now()
			lastRun.SignedAt = &now
		}
	}
	patch, err := json.Marshal(map[string]any{"status": map[string]any{"lastRun": lastRun}})
	if err != nil {
		slog.Warn("run summary: marshal", "err", err)
		return
	}
	um := &sambav1.UpdateMirror{Name: name, Namespace: ns}
	if err := cl.Status().Patch(ctx, um, client.RawPatch(types.MergePatchType, patch)); err != nil {
		slog.Warn("run summary: patch status.lastRun", "err", err)
		return
	}
	slog.Info("run summary published to status.lastRun", "entries", lastRun.Entries, "deltaUpdates", lastRun.DeltaUpdates, "signed", signed)
}

func cmdInspect(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	_ = fs.Parse(args)
	runDumpIndex(ctx)
}

func cmdDiag(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("diag", flag.ExitOnError)
	up := bindUpstream(fs)
	authOnly := fs.Bool("auth-only", false, "only run the upstream authentication handshake, then exit")
	s3SelfTest := fs.Bool("s3-selftest", false, "exercise the S3 transit bucket (put/get/stat/list), then exit")
	_ = fs.Parse(args)
	if *s3SelfTest {
		runS3SelfTest(ctx)
		return
	}
	c, err := serversync.NewClient(up.root, up.caFile, up.accountID)
	if err != nil {
		log.Fatalf("client: %v", err)
	}
	start := time.Now()
	cookie, err := c.Authenticate(ctx)
	if err != nil {
		log.Fatalf("authenticate: %v", err)
	}
	log.Printf("authenticated against %s in %s: cookie expires %s (%d b64 chars)",
		up.root, time.Since(start).Round(time.Millisecond), cookie.Expiration, len(cookie.EncryptedData))
	if *authOnly {
		return
	}
	// Default diag: prove GetConfigData + the category revision list end to end.
	cfg, err := c.GetConfigData(ctx)
	if err != nil {
		log.Fatalf("GetConfigData: %v", err)
	}
	log.Printf("server config: max %d updates per GetUpdateData request", cfg.MaxUpdatesPerRequest)
	cats, err := c.GetRevisionIdList(ctx, true, nil, nil, "")
	if err != nil {
		log.Fatalf("GetRevisionIdList(categories): %v", err)
	}
	log.Printf("category catalog: %d revisions, truncated=%v, anchor=%.40s...", len(cats.Revisions), cats.Truncated, cats.Anchor)
	n := min(len(cats.Revisions), 5)
	metas, _, err := c.GetUpdateData(ctx, cats.Revisions[:n])
	if err != nil {
		log.Fatalf("GetUpdateData: %v", err)
	}
	reTitle := regexp.MustCompile(`<Title>([^<]*)</Title>`)
	reType := regexp.MustCompile(`UpdateType="(\w+)"|CategoryType="(\w+)"|<CategoryType>(\w+)</CategoryType>`)
	for _, m := range metas {
		title, typ := "?", "?"
		if t := reTitle.FindStringSubmatch(m.XML); t != nil {
			title = t[1]
		}
		if t := reType.FindStringSubmatch(m.XML); t != nil {
			typ = t[1] + t[2] + t[3]
		}
		log.Printf("  category %s rev=%d  type=%s  title=%q  (xml %d B)", m.ID[:8], m.RevisionNumber, typ, title, len(m.XML))
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `update-mirror — CNDS update mirror (airgap internet-zone half)

usage: update-mirror <command> [flags]

commands:
  run       mirror the selection from Microsoft DIRECTLY to the destination (what the CronJob invokes)
  inspect   print the store index summary (DUMP_GREP env filters; S3 store)
  diag      troubleshooting: --auth-only / --s3-selftest

Destination (run): --local-dir <path> (client-only), else --oci-repository <repo>, else the S3 bucket (OBC env).
Config comes from the UpdateMirror CRD via the environment (SYNCER_*, UPDATE_MIRROR_OCI_*, OBC env); flags override.
`)
}

// runDumpIndex reads index.json from the bucket and prints a summary (for verification/ops).
func runDumpIndex(ctx context.Context) {
	cfg, err := s3.ConfigFromEnv()
	if err != nil {
		log.Fatalf("s3 config: %v", err)
	}
	st, err := s3.Open(cfg)
	if err != nil {
		log.Fatalf("s3 open: %v", err)
	}
	data, err := st.GetBytes(ctx, store.IndexKey)
	if err != nil {
		log.Fatalf("get index: %v", err)
	}
	ix, err := store.Unmarshal(data)
	if err != nil {
		log.Fatalf("parse index: %v", err)
	}
	byType := map[string]int{}
	for _, e := range ix.Entries {
		byType[e.Type]++
	}
	log.Printf("index: %d entries, syncedAt=%s, byType=%v", len(ix.Entries), ix.SyncedAt.Format(time.RFC3339), byType)
	// Debug: list category titles matching DUMP_GREP (substring, case-insensitive), to find selection strings.
	if g := strings.ToLower(os.Getenv("DUMP_GREP")); g != "" {
		if g == "__software__" {
			for _, e := range ix.Entries {
				if e.Type == "Software" {
					if b, err := st.GetBytes(ctx, store.MetaKey(e.GUID)); err == nil {
						s := string(b)
						if len(s) > 4000 {
							s = s[:4000]
						}
						log.Printf("SOFTWARE %s title=%q kb=%q blob:\n%s", e.GUID[:8], e.Title, e.KB, s)
					}
					break
				}
			}
			return
		}
		if g == "__swlist__" {
			for _, e := range ix.Entries {
				if e.Type == "Software" {
					log.Printf("SW guid=%s kb=%s files=%d bundled=%d title=%q", e.GUID, e.KB, len(e.Files), len(e.BundledChildren), e.Title)
				}
			}
			return
		}
		if after, ok := strings.CutPrefix(g, "guid:"); ok {
			want := after
			byg := map[string]store.Entry{}
			for _, e := range ix.Entries {
				byg[strings.ToLower(e.GUID)] = e
			}
			var show func(id, ind string)
			show = func(id, ind string) {
				e, ok := byg[strings.ToLower(id)]
				if !ok {
					log.Printf("%s%s (ABSENT du store)", ind, id)
					return
				}
				var fn strings.Builder
				for _, f := range e.Files {
					fn.WriteString(" " + f.Name + "(url=" + fmt.Sprintf("%v", f.MUUrl != "") + ",inStore=" + fmt.Sprintf("%v", f.InStore) + ")")
				}
				log.Printf("%s%s type=%s kb=%s files=%d[%s] bundled=%d", ind, id[:8], e.Type, e.KB, len(e.Files), fn.String(), len(e.BundledChildren))
				for _, c := range e.BundledChildren {
					show(c, ind+"  ")
				}
			}
			show(want, "")
			return
		}
		for _, e := range ix.Entries {
			if e.Type == "Category" && (g == "__all__" || strings.Contains(strings.ToLower(e.Title), g)) {
				log.Printf("  CAT title=%q guid=%s", e.Title, e.GUID[:8])
			}
		}
	}
	n := 0
	for _, e := range ix.Entries {
		if e.Title == "" {
			continue
		}
		log.Printf("  %s  type=%s  title=%q  files=%d", e.GUID[:8], e.Type, e.Title, len(e.Files))
		if n++; n >= 8 {
			break
		}
	}
}

// runS3SelfTest exercises the transit bucket end to end (put/get/stat/list) using the OBC environment.
func runS3SelfTest(ctx context.Context) {
	cfg, err := s3.ConfigFromEnv()
	if err != nil {
		log.Fatalf("s3 config: %v", err)
	}
	st, err := s3.Open(cfg)
	if err != nil {
		log.Fatalf("s3 open: %v", err)
	}
	log.Printf("s3 selftest: endpoint=%s bucket=%s", cfg.Endpoint, cfg.Bucket)
	key := "selftest/hello.txt"
	payload := []byte("cnds update-mirror s3 selftest\n")
	if err := st.PutBytes(ctx, key, payload, "text/plain"); err != nil {
		log.Fatalf("put: %v", err)
	}
	got, err := st.GetBytes(ctx, key)
	if err != nil {
		log.Fatalf("get: %v", err)
	}
	size, ok := st.Stat(ctx, key)
	keys, err := st.List(ctx, "selftest/")
	if err != nil {
		log.Fatalf("list: %v", err)
	}
	log.Printf("PUT ok; GET=%q (match=%v); STAT size=%d exists=%v; LIST=%v", string(got), string(got) == string(payload), size, ok, keys)
	log.Printf("s3 selftest OK")
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	// Route controller-runtime's logger (used by the k8s client in publishRunSummary) to slog, so it does not
	// print a "log.SetLogger was never called" stack trace on first use.
	ctrllog.SetLogger(logr.FromSlogHandler(slog.Default().Handler()))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "run", "sync":
		cmdRun(ctx, args)
	case "inspect":
		cmdInspect(ctx, args)
	case "diag":
		cmdDiag(ctx, args)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "update-mirror: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}
