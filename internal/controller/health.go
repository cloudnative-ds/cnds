package controller

import (
	"context"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

// dcObservation is the operator's in-cluster view of one desired DC — what the Health aggregate is built
// from. It is never the client's vantage: reachability is operator→agent, and replication is the agent's
// own DRS view of its partners.
type dcObservation struct {
	name       string
	podPresent bool // pod exists and is not terminating
	reachable  bool // the operator reached the DC's agent (Samba actually-serving is covered by readiness)
	ready      bool // pod is Ready (the replication barrier keeps a joined DC un-ready until it converges)
}

// domainHealth aggregates per-DC observations into the domain health and a human message. Pure: unit-tested
// without a cluster. A DC is "serving" when its pod is present, its agent is reachable and it is ready
// (readiness already subsumes replication convergence via the barrier). provisioned gates the provisioning
// window (before the first DC exists there is nothing to judge). Continuous post-convergence DRS health is
// a follow-up (it needs a replication probe that does not bump the USN).
func domainHealth(obs []dcObservation, provisioned bool) (sambav1.DomainHealth, string) {
	if !provisioned || len(obs) == 0 {
		return sambav1.HealthUnknown, ""
	}
	serving := 0
	var problems []string
	for _, o := range obs {
		switch {
		case !o.podPresent:
			problems = append(problems, o.name+": pod missing")
		case !o.reachable:
			problems = append(problems, o.name+": agent unreachable")
		case !o.ready:
			problems = append(problems, o.name+": not ready")
		default:
			serving++
		}
	}
	switch {
	case serving == len(obs):
		return sambav1.HealthOK, ""
	case serving == 0:
		return sambav1.HealthCritical, "no serving domain controller: " + strings.Join(problems, "; ")
	default:
		return sambav1.HealthDegraded, strings.Join(problems, "; ")
	}
}

// reconcileHealth surveys every desired DC from inside the cluster, sets the aggregate Health on the status,
// and returns per-DC reachability (agent responded and Samba is up) for the bring-up loop to record. It is
// read-only toward the directory (it only fetches agent status over HTTP), so it does not perturb the
// "operator restart writes nothing" invariant.
func (r *SambaDomainReconciler) reconcileHealth(ctx context.Context, d *sambav1.SambaDomain) map[string]bool {
	obs := make([]dcObservation, 0, len(resources.Instances(d)))
	reachable := map[string]bool{}
	// "provisioned" is derived from the live agents too, not only d.Status.DomainSID: the SID is written later
	// in this same reconcile (observeAgent), so on the provisioning pass the status field still lags.
	provisioned := d.Status.DomainSID != ""
	for _, inst := range resources.Instances(d) {
		name := resources.DCName(d, inst)
		o := dcObservation{name: name}
		pod := &corev1.Pod{}
		if err := r.Get(ctx, types.NamespacedName{Namespace: d.Namespace, Name: name}, pod); err == nil && pod.DeletionTimestamp == nil {
			o.podPresent = true
			o.ready = podReady(pod)
			if st, serr := r.Agent.Status(ctx, pod); serr == nil {
				o.reachable = true // the agent answered; whether Samba is actually serving is covered by readiness
				provisioned = provisioned || st.Provisioned
			}
		}
		obs = append(obs, o)
		reachable[name] = o.reachable
	}
	d.Status.Health, d.Status.HealthMessage = domainHealth(obs, provisioned)
	return reachable
}
