/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"bufio"
	"context"
	"strings"

	"crypto/tls"
	"flag"
	"os"

	"github.com/cloudnative-ds/cnds/internal/agent"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	sambaadv1alpha1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/controller"
	"github.com/cloudnative-ds/cnds/internal/resources"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(sambaadv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	// Subcommand: `/manager strip-finalizers` is a MANUAL teardown escape-hatch (not wired as a Helm hook —
	// see cmd/stripfinalizers.go and docs/lifecycle.md). It runs before flag parsing (a positional arg would
	// otherwise stop flag.Parse) and exits.
	if len(os.Args) > 1 && os.Args[1] == "strip-finalizers" {
		if err := stripFinalizers(); err != nil {
			setupLog.Error(err, "strip-finalizers failed")
			os.Exit(1)
		}
		os.Exit(0)
	}
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var webhookPort int
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var tlsOpts []func(*tls.Config)
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.IntVar(&webhookPort, "webhook-port", 9443, "Port the webhook server listens on. "+
		"Defaults to 9443. Set -1 to disable the webhook server.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	opts := zap.Options{
		Development: true,
	}
	var dcImage, fsImage, radiusImage, agentImage, clusterDNS, watchNamespaces, directoryResync, podDefaultsFile string
	var ldapProxyImage, s3UploaderImage, updateServerImage, updateMirrorImage, chronyImage string
	flag.StringVar(&directoryResync, "directory-resync", os.Getenv("CNDS_DIRECTORY_RESYNC"),
		"Drift check period of directory resources in Managed domains (Go duration). Empty means 60s.")
	flag.StringVar(&agentImage, "agent-image", os.Getenv("CNDS_AGENT_IMAGE"),
		"Image shipping the DC agent (the operator image), pinned by digest.")
	flag.StringVar(&watchNamespaces, "watch-namespaces", os.Getenv("WATCH_NAMESPACES"),
		"Comma-separated namespaces the operator manages. Required: the operator has no cluster-wide rights.")
	flag.StringVar(&dcImage, "dc-image", os.Getenv("CNDS_DC_IMAGE"), "Default DC image, pinned by digest.")
	flag.StringVar(&podDefaultsFile, "pod-defaults-file", os.Getenv("CNDS_POD_DEFAULTS_FILE"),
		"Path to the per-pod-type scheduling/resources defaults (Helm-rendered ConfigMap mounted into the operator).")
	flag.StringVar(&fsImage, "fileserver-image", os.Getenv("CNDS_FILESERVER_IMAGE"), "Default file server image, pinned by digest.")
	flag.StringVar(&radiusImage, "radius-image", os.Getenv("CNDS_RADIUS_IMAGE"), "Default RADIUS image, pinned by digest.")
	flag.StringVar(&s3UploaderImage, "s3-uploader-image", os.Getenv("CNDS_S3_UPLOADER_IMAGE"), "Image for the backup S3 upload / restore pull containers (it sees S3 creds and the full archive), pinned by digest (S-12).")
	flag.StringVar(&ldapProxyImage, "ldap-proxy-image", os.Getenv("CNDS_LDAP_PROXY_IMAGE"), "Federation gateway (LDAP->GSSAPI) image, pinned by digest.")
	flag.StringVar(&updateServerImage, "update-server-image", os.Getenv("CNDS_UPDATE_SERVER_IMAGE"), "Update server (update-server) image, pinned by digest. Its own image (not the operator/agent image) — a dedicated from-scratch binary.")
	flag.StringVar(&updateMirrorImage, "update-mirror-image", os.Getenv("CNDS_UPDATE_MIRROR_IMAGE"), "Update mirror (update-mirror) image, pinned by digest — its own from-scratch binary.")
	flag.StringVar(&chronyImage, "chrony-image", os.Getenv("CNDS_CHRONY_IMAGE"), "Dedicated chrony (signed MS-SNTP) sidecar image, pinned by digest. Its own minimal image (patched chrony, SAMBA #14757 ExtendedAuthenticator for FL 2012+) — not the DC image. Empty falls back to the DC image, which still carries chronyd.")
	flag.StringVar(&clusterDNS, "cluster-dns", os.Getenv("CNDS_CLUSTER_DNS"),
		"Default DNS forwarder of the DCs. Empty means the first nameserver of the operator pod.")
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	resources.SetS3UploaderImage(s3UploaderImage) // S-12: pin/override the backup S3 image (chart image.s3Uploader)
	if podDefaultsFile != "" {
		if err := resources.LoadPodDefaults(podDefaultsFile); err != nil {
			setupLog.Error(err, "failed to load pod scheduling defaults", "file", podDefaultsFile)
			os.Exit(1)
		}
	}

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("Disabling HTTP/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts: webhookTLSOpts,
		Port:    webhookPort,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	namespaces := map[string]cache.Config{}
	for ns := range strings.SplitSeq(watchNamespaces, ",") {
		if ns = strings.TrimSpace(ns); ns != "" {
			namespaces[ns] = cache.Config{}
		}
	}
	if len(namespaces) == 0 {
		setupLog.Error(nil, "--watch-namespaces (or WATCH_NAMESPACES) is required")
		os.Exit(1)
	}
	cfg := ctrl.GetConfigOrDie()
	// The operator holds no cluster-scoped rights (its ClusterRole is bound per watched namespace, never
	// cluster-wide), so it cannot list namespaces to learn which still exist. Probe each watched namespace
	// with a direct List of a resource it owns: a deleted namespace takes its RoleBinding with it, so the
	// probe comes back Forbidden (or NotFound) and we drop that namespace — otherwise the cache hard-fails
	// to sync it on the next restart and the manager crash-loops (seen after a namespace was cleaned up).
	if probe, perr := client.New(cfg, client.Options{Scheme: scheme}); perr == nil {
		for ns := range namespaces {
			var l sambaadv1alpha1.SambaDomainList
			err := probe.List(context.Background(), &l, client.InNamespace(ns), client.Limit(1))
			switch {
			case apierrors.IsForbidden(err) || apierrors.IsNotFound(err):
				setupLog.Info("dropping watched namespace that is unavailable (deleted, or no RoleBinding here)", "namespace", ns)
				delete(namespaces, ns)
			case err != nil:
				setupLog.Error(err, "could not probe watched namespace; keeping it", "namespace", ns)
			}
		}
	} else {
		setupLog.Error(perr, "could not build the namespace probe client; keeping all watched namespaces")
	}
	if len(namespaces) == 0 {
		setupLog.Error(nil, "none of the configured watch namespaces are available")
		os.Exit(1)
	}
	watched := make([]string, 0, len(namespaces))
	for ns := range namespaces {
		watched = append(watched, ns)
	}
	setupLog.Info("namespace-scoped operator", "namespaces", watched)
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  cache.Options{DefaultNamespaces: namespaces},
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "08782ff3.example.org",
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "Failed to start manager")
		os.Exit(1)
	}

	if agentImage == "" {
		setupLog.Error(nil, "--agent-image (or CNDS_AGENT_IMAGE) is required: the operator image, which ships the DC agent")
		os.Exit(1)
	}
	if dcImage == "" {
		setupLog.Error(nil, "--dc-image (or CNDS_DC_IMAGE) is required")
		os.Exit(1)
	}
	if clusterDNS == "" {
		clusterDNS = firstNameserver("/etc/resolv.conf")
	}
	setupLog.Info("DC defaults", "image", dcImage, "agentImage", agentImage, "clusterDNS", clusterDNS)
	if err := (&controller.SambaDomainReconciler{
		Client:          mgr.GetClient(),
		Scheme:          mgr.GetScheme(),
		Agent:           &agent.HTTPClient{},
		AgentImage:      agentImage,
		Recorder:        mgr.GetEventRecorder("cnds"),
		DefaultImage:    dcImage,
		ChronyImage:     chronyImage,
		ClusterDNS:      clusterDNS,
		DirectoryResync: directoryResync,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambadomain")
		os.Exit(1)
	}
	if err := (&controller.SambaFileServerReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Agent: &agent.HTTPClient{},
		Recorder: mgr.GetEventRecorder("cnds"), DefaultImage: fsImage, AgentImage: agentImage,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambafileserver")
		os.Exit(1)
	}
	if err := (&controller.SambaDomainROReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Recorder: mgr.GetEventRecorder("cnds"),
		DefaultImage: dcImage, AgentImage: agentImage, ChronyImage: chronyImage, ClusterDNS: clusterDNS,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambadomainro")
		os.Exit(1)
	}
	if err := (&controller.SambaDomainBackupReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Recorder: mgr.GetEventRecorder("cnds"), DCImage: dcImage,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambadomainbackup")
		os.Exit(1)
	}
	if err := (&controller.SambaDomainRestoreReconciler{
		Client: mgr.GetClient(), Recorder: mgr.GetEventRecorder("cnds"),
		KubeClient: kubernetes.NewForConfigOrDie(mgr.GetConfig()),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambadomainrestore")
		os.Exit(1)
	}
	if err := (&controller.SambaScheduledBackupReconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: mgr.GetScheme(), Recorder: mgr.GetEventRecorder("cnds"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambascheduledbackup")
		os.Exit(1)
	}
	if err := (&controller.SambaRadiusReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(), RadiusImage: radiusImage, AgentImage: agentImage,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambaradius")
		os.Exit(1)
	}
	if err := (&controller.SambaCertEnrollmentReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Image: agentImage,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambacertenrollment")
		os.Exit(1)
	}
	if err := (&controller.SambaCertRevocationReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Recorder: mgr.GetEventRecorder("cnds"), Image: agentImage,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambacertrevocation")
		os.Exit(1)
	}
	if err := (&controller.SambaGMSAKeytabReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(), AgentImage: agentImage, DCImage: dcImage,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambagmsa-keytab")
		os.Exit(1)
	}
	if err := (&controller.SambaServiceAccountReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambaserviceaccount")
		os.Exit(1)
	}
	if err := (&controller.SambaFederationReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(), LDAPProxyImage: ldapProxyImage,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "sambafederation")
		os.Exit(1)
	}
	if updateServerImage == "" {
		updateServerImage = agentImage // fallback so a cluster without CNDS_UPDATE_SERVER_IMAGE still runs; prefer the dedicated image
	}
	if updateMirrorImage == "" {
		updateMirrorImage = updateServerImage // fallback; prefer the dedicated update-mirror image
	}
	if err := (&controller.UpdateServerReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Image: updateServerImage,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "updateserver")
		os.Exit(1)
	}
	if err := (&controller.UpdateMirrorReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Image: updateMirrorImage,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "updatemirror")
		os.Exit(1)
	}
	if err := (&controller.UpdateApprovalReconciler{
		Client: mgr.GetClient(), Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "updateapproval")
		os.Exit(1)
	}
	for _, kind := range controller.DirectoryKinds {
		if err := (&controller.DirectoryGatekeeper{Client: mgr.GetClient(), Kind: kind}).SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "Failed to create controller", "controller", "gatekeeper-"+kind.Name)
			os.Exit(1)
		}
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("Starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "Failed to run manager")
		os.Exit(1)
	}
}

// firstNameserver returns the first nameserver of a resolv.conf: in a pod, the cluster DNS.
func firstNameserver(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[0] == "nameserver" {
			return fields[1]
		}
	}
	return ""
}
