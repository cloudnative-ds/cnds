// Package metrics exposes cnds's business metrics on the controller-runtime metrics endpoint. Every value
// is derived from a resource's status (which the operator already holds) — never from a Secret or a live DC
// query — so publishing metrics adds no privilege. The metrics server itself is enabled with
// --metrics-bind-address on the operator.
package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

const namespace = "cnds"

var (
	domainReady = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "domain", Name: "ready",
		Help: "1 if the SambaDomain Ready condition is true, else 0.",
	}, []string{"namespace", "domain"})

	domainHealth = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "domain", Name: "health_code",
		Help: "Domain health: 0=OK, 1=Degraded, 2=Critical, 3=Unknown.",
	}, []string{"namespace", "domain"})

	domainDCTotal = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "domain", Name: "dc_total",
		Help: "Number of domain controllers the operator tracks for this domain.",
	}, []string{"namespace", "domain"})

	domainDCReady = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "domain", Name: "dc_ready",
		Help: "Number of domain controllers currently Ready.",
	}, []string{"namespace", "domain"})

	domainFunctionalLevel = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "domain", Name: "functional_level_info",
		Help: "Info metric (always 1) carrying the domain's current AD functional level as a label.",
	}, []string{"namespace", "domain", "level"})

	dcReady = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "dc", Name: "ready",
		Help: "1 if this domain controller is Ready (serving clients), else 0.",
	}, []string{"namespace", "domain", "dc"})

	dcReachable = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "dc", Name: "reachable",
		Help: "1 if the operator reached this DC's agent and its Samba is running, else 0.",
	}, []string{"namespace", "domain", "dc"})

	fsmoRole = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "domain", Name: "fsmo_role",
		Help: "Info metric (always 1): which DC (holder) owns each FSMO role.",
	}, []string{"namespace", "domain", "role", "holder"})

	backupLastSuccess = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "backup", Name: "last_success_timestamp_seconds",
		Help: "Unix time of the last successfully completed SambaDomainBackup for this domain.",
	}, []string{"namespace", "domain"})

	domainSecurityProfile = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "domain", Name: "security_profile_info",
		Help: "Info metric (always 1): the domain's smb.conf security baseline (Hardened or Compatible).",
	}, []string{"namespace", "domain", "profile"})

	domainSecurityWeakened = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "domain", Name: "security_weakened",
		Help: "1 if spec.security.overrides weaken the Hardened profile (SecurityProfileWeakened condition), else 0.",
	}, []string{"namespace", "domain"})

	domainManagement = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "domain", Name: "management_info",
		Help: "Info metric (always 1): the domain's management mode (Managed or Detached).",
	}, []string{"namespace", "domain", "mode"})

	componentReady = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "component", Name: "ready",
		Help: "1 if the component CR's Ready condition is true, else 0 (component: fileserver, radius, federation, certenrollment).",
	}, []string{"namespace", "component", "name"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		domainReady, domainHealth, domainDCTotal, domainDCReady, domainFunctionalLevel,
		dcReady, dcReachable, fsmoRole, backupLastSuccess,
		domainSecurityProfile, domainSecurityWeakened, domainManagement,
		componentReady,
	)
}

// RecordComponent refreshes the readiness gauge for a non-domain component CR (file server, RADIUS,
// federation gateway) from its Ready condition. Derived from status only — no Secret, no live query.
func RecordComponent(component, ns, name string, conditions []metav1.Condition) {
	ready := 0.0
	if meta.IsStatusConditionTrue(conditions, "Ready") {
		ready = 1
	}
	componentReady.With(prometheus.Labels{"namespace": ns, "component": component, "name": name}).Set(ready)
}

// ForgetComponent drops a component's readiness series, called when its CR is deleted.
func ForgetComponent(component, ns, name string) {
	componentReady.Delete(prometheus.Labels{"namespace": ns, "component": component, "name": name})
}

func healthCode(h sambav1.DomainHealth) float64 {
	switch string(h) {
	case "OK":
		return 0
	case "Degraded":
		return 1
	case "Critical":
		return 2
	default: // Unknown or empty
		return 3
	}
}

// RecordDomain refreshes all per-domain metrics from the SambaDomain status. The per-DC and info series
// (functional level, FSMO holders) are cleared for this domain first, so a DC that leaves the set or a role
// that moves does not leave a stale series behind.
func RecordDomain(d *sambav1.SambaDomain) {
	dom := prometheus.Labels{"namespace": d.Namespace, "domain": d.Name}

	ready := 0.0
	if meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionReady) {
		ready = 1
	}
	domainReady.With(dom).Set(ready)
	domainHealth.With(dom).Set(healthCode(d.Status.Health))

	// Clear the variable-cardinality series for this domain before re-setting them.
	dcReady.DeletePartialMatch(dom)
	dcReachable.DeletePartialMatch(dom)
	fsmoRole.DeletePartialMatch(dom)
	domainFunctionalLevel.DeletePartialMatch(dom)

	readyCount := 0.0
	for _, dc := range d.Status.DomainControllers {
		l := prometheus.Labels{"namespace": d.Namespace, "domain": d.Name, "dc": dc.Name}
		dcReady.With(l).Set(b2f(dc.Ready))
		dcReachable.With(l).Set(b2f(dc.Reachable))
		if dc.Ready {
			readyCount++
		}
		for _, role := range dc.FSMORoles {
			fsmoRole.With(prometheus.Labels{"namespace": d.Namespace, "domain": d.Name, "role": role, "holder": dc.Name}).Set(1)
		}
	}
	domainDCTotal.With(dom).Set(float64(len(d.Status.DomainControllers)))
	domainDCReady.With(dom).Set(readyCount)

	if lvl := d.Status.FunctionalLevel; lvl != "" {
		domainFunctionalLevel.With(prometheus.Labels{"namespace": d.Namespace, "domain": d.Name, "level": lvl}).Set(1)
	}

	// Security posture (hardening): the baseline profile, whether overrides weaken it, and the management mode.
	profile := string(d.Spec.Security.Profile)
	if profile == "" {
		profile = string(sambav1.ProfileHardened) // the operator default
	}
	mode := string(d.Spec.Management)
	if mode == "" {
		mode = "Detached" // the operator default (no directory writes)
	}
	weak := 0.0
	if meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionSecurityProfileWeakened) {
		weak = 1
	}
	domainSecurityProfile.DeletePartialMatch(dom)
	domainManagement.DeletePartialMatch(dom)
	domainSecurityProfile.With(prometheus.Labels{"namespace": d.Namespace, "domain": d.Name, "profile": profile}).Set(1)
	domainManagement.With(prometheus.Labels{"namespace": d.Namespace, "domain": d.Name, "mode": mode}).Set(1)
	domainSecurityWeakened.With(dom).Set(weak)
}

// ForgetDomain drops every series for a domain, called when the SambaDomain is being deleted so metrics do
// not linger for a domain that no longer exists.
func ForgetDomain(ns, name string) {
	dom := prometheus.Labels{"namespace": ns, "domain": name}
	for _, m := range []*prometheus.GaugeVec{
		domainReady, domainHealth, domainDCTotal, domainDCReady, domainFunctionalLevel,
		dcReady, dcReachable, fsmoRole, backupLastSuccess,
		domainSecurityProfile, domainSecurityWeakened, domainManagement,
	} {
		m.DeletePartialMatch(dom)
	}
}

// RecordBackupSuccess sets the last-successful-backup timestamp for a domain, so "backup too old" can be
// alerted on. Called by the backup controller when a SambaDomainBackup completes.
func RecordBackupSuccess(ns, domain string, t time.Time) {
	backupLastSuccess.With(prometheus.Labels{"namespace": ns, "domain": domain}).Set(float64(t.Unix()))
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
