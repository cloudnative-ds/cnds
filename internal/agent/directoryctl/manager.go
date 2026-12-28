package directoryctl

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// Environment of a Managed DC pod, set by the operator.
const (
	EnvManaged   = "CNDS_MANAGED"          // "true" only for Managed domains
	EnvDomain    = "CNDS_DOMAIN_NAME"      // SambaDomain name
	EnvNamespace = "POD_NAMESPACE"         // downward API
	EnvResync    = "CNDS_DIRECTORY_RESYNC" // drift check period, default 60s
	HMACKeyFile  = "/var/lib/samba/.cnds/hmac.key"
	samLDB       = "/var/lib/samba/private/sam.ldb"
)

// Options of the directory reconcilers of one DC.
type Options struct {
	Runner      directory.Runner
	TrustDNS    TrustDNS // wires a trust's bind9 forward zone + hot-reload; nil when the DC is not bind9 (#2)
	Zone        string   // lower-case realm
	HostName    string   // dc-0
	Syncs       *atomic.Int64
	Join        *JoinReport    // join-infra readiness reported up to the agent status (S-08)
	NTAuth      *NTAuthReport  // unmanaged NTAuth entries reported up to the agent status (S-10/point-3)
	GPOScan     *GPOScanReport // GPOs owned by no SambaGroupPolicy, reported up to the agent status (gpo-ou-findings #3)
	AdminExpiry *atomic.Int64  // Administrator password expiry (AD filetime), reported up to the agent status
}

// Enabled tells whether this pod belongs to a Managed domain.
func Enabled() bool { return os.Getenv(EnvManaged) == "true" }

// Run starts the reconcilers and blocks until ctx is done.
func Run(ctx context.Context, o Options) error {
	ns, domain := os.Getenv(EnvNamespace), os.Getenv(EnvDomain)
	if ns == "" || domain == "" {
		return fmt.Errorf("%s and %s must be set", EnvNamespace, EnvDomain)
	}
	resync := time.Minute
	if v := os.Getenv(EnvResync); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("%s: %w", EnvResync, err)
		}
		resync = d
	}
	key, err := hmacKey()
	if err != nil {
		return err
	}
	ldb := &directory.LDB{Runner: o.Runner, URL: samLDB}
	base, err := baseDN(ctx, ldb)
	if err != nil {
		return err
	}

	sch := runtime.NewScheme()
	_ = corev1.AddToScheme(sch)
	_ = sambav1.AddToScheme(sch)
	ctrl.SetLogger(zap.New(zap.UseDevMode(true)))
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 sch,
		Cache:                  cache.Options{DefaultNamespaces: map[string]cache.Config{ns: {}}},
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
		// The agent re-runs this manager on restart (runDirectory loops). controller-runtime validates
		// controller names against a PROCESS-GLOBAL registry, so re-registering "ou", "user", … on the second
		// run fails with "controller with name ou already exists" and crash-loops the directory reconcilers.
		// Skip that validation — metrics are disabled here anyway (BindAddress "0"), so unique names are moot.
		Controller: config.Controller{SkipNameValidation: new(true)},
		// All Managed DCs run these reconcilers, but only ONE may write the directory: the single-writer gate
		// is isDirectoryWriter (the PDC-emulator holder) applied per directory reconciler (S-04), not
		// controller-runtime leader election — the FSMO reconciler must keep running on every DC.
		LeaderElection: false,
	})
	if err != nil {
		return err
	}
	env := &Env{
		Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Recorder: mgr.GetEventRecorder("cnds-agent"), Namespace: ns, Domain: domain,
		BaseDN: base, Zone: o.Zone, HostName: o.HostName, LDB: ldb,
		DNS:      &directory.DNS{Runner: o.Runner, Server: o.HostName + "." + o.Zone, Zone: o.Zone},
		TrustDNS: o.TrustDNS,
		Resync:   resync, HMACKey: key, Syncs: o.Syncs, Join: o.Join, NTAuth: o.NTAuth, GPOScan: o.GPOScan, AdminExpiry: o.AdminExpiry,
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaOrganizationalUnit{}).Named("ou").Complete(&OUReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaUser{}).Named("user").Complete(&UserReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaComputer{}).Named("computer").Complete(&ComputerReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaGroup{}).Named("group").Complete(&GroupReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaDNSRecord{}).Named("dnsrecord").Complete(&DNSRecordReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaDNSZone{}).Named("dnszone").Complete(&DNSZoneReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaSite{}).Named("site").Complete(&SiteReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaGroupPolicy{}).Named("grouppolicy").Complete(&GPOReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaTrustedCA{}).Named("trustedca").Complete(&CAReconciler{env}); err != nil {
		return err
	}
	// AD trust to a foreign forest (PDC-only). Needs dns.backend=bind9 + a conditionalForwarder for the
	// remote realm so the remote DC-locator records resolve without a forwarding loop.
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaTrust{}).Named("trust").Complete(&TrustReconciler{env}); err != nil {
		return err
	}
	// Domain-level, PDC-only: surfaces unmanaged NTAuth entries even when no SambaTrustedCA exists (point-3).
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaDomain{}).Named("ntauthscan").Complete(&NTAuthScanReconciler{&CAReconciler{env}}); err != nil {
		return err
	}
	// Publishes issued S/MIME certs into each enrollee's userCertificate (opt-in per SambaCertEnrollment), so
	// S/MIME encryption discovers recipients via the directory — the AD CS "publish to AD" behaviour.
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaCertEnrollment{}).Named("certpublish").Complete(&CertPublishReconciler{env}); err != nil {
		return err
	}
	// Domain-level, PDC-only: surfaces GPOs owned by no SambaGroupPolicy, even when none exists (gpo-ou-findings #3).
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaDomain{}).Named("gposcan").Complete(&GPOScanReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaDomain{}).Named("evict").Complete(&EvictReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaDomain{}).Named("fsmo").Complete(&FSMOReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaDomain{}).Named("joininfra").Complete(&JoinInfraReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaDomain{}).Named("passwordpolicy").Complete(&PasswordPolicyReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaPasswordPolicy{}).Named("pso").Complete(&PSOReconciler{env}); err != nil {
		return err
	}
	// Domain-level, PDC-only (schema master): extends the AD schema with the Windows LAPS msLAPS-* attributes
	// when spec.directory.laps.schemaExtension is set. Idempotent and irreversible.
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaDomain{}).Named("laps").Complete(&LAPSReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaFileServer{}).Named("fsjoin").Complete(&FSJoinReconciler{env}); err != nil {
		return err
	}
	if err := ctrl.NewControllerManagedBy(mgr).For(&sambav1.SambaGMSA{}).Named("gmsa").Complete(&GMSAReconciler{env}); err != nil {
		return err
	}
	return mgr.Start(ctx)
}

func baseDN(ctx context.Context, ldb *directory.LDB) (string, error) {
	es, err := ldb.Search(ctx, "", "base", "", "defaultNamingContext")
	if err != nil {
		return "", err
	}
	if len(es) == 0 || es[0].First("defaultNamingContext") == "" {
		return "", fmt.Errorf("no defaultNamingContext in %s", samLDB)
	}
	return es[0].First("defaultNamingContext"), nil
}

// hmacKey returns the key of the password fingerprints. It lives on the DC volume only, so a fingerprint
// in a status cannot be checked offline.
func hmacKey() ([]byte, error) {
	if b, err := os.ReadFile(HMACKeyFile); err == nil && len(b) == 32 {
		return b, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	tmp := HMACKeyFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return nil, err
	}
	return b, os.Rename(tmp, HMACKeyFile)
}

// ZoneOf returns the AD zone of a realm.
func ZoneOf(realm string) string { return strings.ToLower(realm) }
