// update-server is the CNDS update server: it speaks MS-WUSP to Windows Update Agents and serves real Microsoft
// update metadata + signed content from a mirrored store, so airgapped Windows clients patch without a
// Windows Server Update Services. The operator (UpdateServer CRD) deploys it from the operator image. See internal/updates.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cloudnative-ds/cnds/internal/updates"
	"github.com/cloudnative-ds/cnds/internal/updates/attest"
	"github.com/cloudnative-ds/cnds/internal/updates/ocistore"
	"github.com/cloudnative-ds/cnds/internal/updates/s3"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	addr := flag.String("addr", env("UPDATE_SERVER_ADDR", ":8530"), "listen address")
	metricsAddr := flag.String("metrics-addr", env("UPDATE_SERVER_METRICS_ADDR", ":9100"), "metrics + /_status listen address (plain HTTP); empty disables it")
	self := flag.String("self", env("UPDATE_SERVER_SELF", ""), "self base URL for content links (e.g. http://<lb>:8530)")
	store := flag.String("store", env("UPDATE_SERVER_STORE", "/var/lib/update-server/store"), "upsync metadata store directory")
	fullMeta := flag.String("full-meta", env("UPDATE_SERVER_FULL_META", "/var/lib/update-server/meta"), "full-metadata dump dir (real CbsData/applicability)")
	contentDir := flag.String("content-dir", env("UPDATE_SERVER_CONTENT", "/var/lib/update-server/content"), "signed payload directory served under /content/")
	leafGUIDs := flag.String("leaf-guids", env("UPDATE_SERVER_LEAF_GUIDS", ""), "comma-separated update GUIDs to offer (bundle parent/children auto-added)")
	leafLimit := flag.Int("leaf-limit", 0, "cap on software leaves offered (0 = all)")
	includeSuperseded := flag.Bool("include-superseded", false, "also offer superseded leaves")
	biggestFirst := flag.Bool("biggest-first", false, "offer the largest leaves first")
	approvals := flag.String("approvals", env("UPDATE_SERVER_APPROVALS", "/etc/update-server/approvals.json"), "path to the approval policy (mounted ConfigMap); absent file = unmanaged (offer all)")
	ociRepo := flag.String("oci-repository", env("UPDATE_SERVER_OCI_REPOSITORY", ""), "serve the catalog + content from this OCI registry repository")
	ociPlainHTTP := flag.Bool("oci-plain-http", false, "talk to the OCI registry over plain HTTP")
	ociAuthFile := flag.String("oci-auth-file", env("UPDATE_SERVER_OCI_AUTH_FILE", ""), "path to a dockerconfigjson with registry credentials (else OCI_USERNAME/OCI_PASSWORD)")
	ociCACert := flag.String("oci-cacert", env("UPDATE_SERVER_OCI_CACERT", ""), "path to a CA bundle (PEM) to trust for the registry TLS (a private-CA/airgap registry)")
	verifyKey := flag.String("verify-key", env("UPDATE_SERVER_VERIFY_KEY", ""), "cosign public key ref (file path, env://VAR, k8s://ns/secret) to verify the catalog's OCI 1.1 referrer signature before serving; empty = no verification")
	requireSignature := flag.Bool("require-signature", env("UPDATE_SERVER_REQUIRE_SIGNATURE", "") == "true", "refuse to serve if the catalog signature is missing or invalid (else warn and serve)")
	flag.Parse()

	cfg := updates.Config{
		SelfURL:           *self,
		MetricsAddr:       *metricsAddr,
		StoreDir:          *store,
		FullMetaDir:       *fullMeta,
		ContentDir:        *contentDir,
		LeafLimit:         *leafLimit,
		IncludeSuperseded: *includeSuperseded,
		BiggestFirst:      *biggestFirst,
		ApprovalsPath:     *approvals,
	}
	if *leafGUIDs != "" {
		cfg.LeafGUIDs = strings.Split(*leafGUIDs, ",")
	}

	// Airgap mode: when the OBC environment is present (BUCKET_HOST etc.), serve the native store + content
	// straight from the S3 transit bucket instead of local directories.
	if os.Getenv("BUCKET_HOST") != "" {
		s3cfg, err := s3.ConfigFromEnv()
		if err != nil {
			log.Fatalf("update-server s3: %v", err)
		}
		bucket, err := s3.Open(s3cfg)
		if err != nil {
			log.Fatalf("update-server s3: %v", err)
		}
		cfg.S3 = bucket
		log.Printf("update-server: airgap mode, serving from S3 bucket %s at %s", s3cfg.Bucket, s3cfg.Endpoint)
	}

	// Airgap mode (OCI): serve the catalog + content straight from an OCI registry repository.
	if *ociRepo != "" {
		user, pass, err := ocistore.ResolveCreds(*ociAuthFile, *ociRepo)
		if err != nil {
			log.Fatalf("update-server oci creds: %v", err)
		}
		// Pass the CA PATH (not the bytes): the client re-reads it per connection, so rotating the mounted
		// ConfigMap takes effect without restarting the server.
		oci, err := ocistore.New(ocistore.Config{
			Repository: *ociRepo, Username: user, Password: pass, PlainHTTP: *ociPlainHTTP, CACertPath: *ociCACert,
		})
		if err != nil {
			log.Fatalf("update-server oci: %v", err)
		}
		cfg.OCI = oci
		log.Printf("update-server: airgap mode, serving from OCI registry %s", *ociRepo)

		// Record the _catalog manifest digest we are serving, regardless of signing — the operator surfaces it as
		// UpdateServer.status.catalogDigest and compares it to the mirror's to detect replication lag (freshness).
		if d, _, derr := oci.SignatureReferrer(context.Background(), ocistore.CatalogTag); derr == nil {
			cfg.CatalogDigest = d
		}

		// Supply-chain gate: verify the catalog's cosign signature (OCI 1.1 referrer) before serving. In the
		// isolated zone this is how we refuse an update store that wasn't signed by our mirror's key. The result
		// is recorded in cfg.Signature so the operator can surface it in UpdateServer.status (not just the logs).
		if *verifyKey != "" {
			sig := &updates.SignatureStatus{Mode: "verify", CheckedAt: time.Now().UTC().Format(time.RFC3339)}
			if *requireSignature {
				sig.Mode = "require"
			}
			ref := strings.TrimRight(*ociRepo, "/") + ":" + ocistore.CatalogTag
			sig.Digest = cfg.CatalogDigest // the _catalog manifest digest we resolved above (same form as the mirror's)
			reg := attest.Registry{Username: user, Password: pass, PlainHTTP: *ociPlainHTTP, CACert: *ociCACert}
			if err := attest.Verify(context.Background(), ref, *verifyKey, reg); err != nil {
				sig.Verified = false
				sig.Error = err.Error()
				if *requireSignature {
					log.Fatalf("update-server: catalog signature verification failed (refusing to serve): %v", err)
				}
				log.Printf("update-server: WARNING catalog signature verification failed, serving anyway (require-signature=false): %v", err)
			} else {
				sig.Verified = true
				log.Printf("update-server: catalog signature verified (cosign, OCI 1.1 referrer)")
			}
			cfg.Signature = sig
		} else if *requireSignature {
			log.Fatalf("update-server: require-signature set but no --verify-key provided")
		}
	}

	srv, err := updates.NewServer(cfg)
	if err != nil {
		log.Fatalf("update-server: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := srv.Run(ctx, *addr); err != nil {
		log.Fatalf("update-server: %v", err)
	}
}
