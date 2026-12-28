package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/recorder"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/agent"
	"github.com/cloudnative-ds/cnds/internal/metrics"
	"github.com/cloudnative-ds/cnds/internal/resources"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

// SambaFileServerReconciler manages SMB member servers and their shares.
type SambaFileServerReconciler struct {
	client.Client
	Scheme       *runtime.Scheme
	Agent        agent.Client
	Recorder     recorder.EventRecorder
	DefaultImage string // default file server image
	AgentImage   string // operator image shipping the agent
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambafileservers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambafileservers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambafileservers/finalizers,verbs=update

func (r *SambaFileServerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	fs := &sambav1.SambaFileServer{}
	if err := r.Get(ctx, req.NamespacedName, fs); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !fs.DeletionTimestamp.IsZero() {
		return r.finalize(ctx, fs)
	}
	if controllerutil.AddFinalizer(fs, sambav1.FileServerFinalizer) {
		return ctrl.Result{RequeueAfter: time.Second}, r.Update(ctx, fs)
	}
	defer func() { metrics.RecordComponent("fileserver", fs.Namespace, fs.Name, fs.Status.Conditions) }()
	before := fs.Status.DeepCopy()
	res, err := r.reconcile(ctx, fs)
	fs.Status.ObservedGeneration = fs.Generation
	if !equality.Semantic.DeepEqual(before, &fs.Status) {
		if uerr := r.Status().Update(ctx, fs); uerr != nil {
			if apierrors.IsConflict(uerr) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, uerr
		}
	}
	return res, err
}

func (r *SambaFileServerReconciler) notReady(fs *sambav1.SambaFileServer, reason, msg string) {
	meta.SetStatusCondition(&fs.Status.Conditions, metav1.Condition{
		Type: "Ready", Status: metav1.ConditionFalse, Reason: reason, Message: msg, ObservedGeneration: fs.Generation})
}

// domainInfo is what the file server needs from its domain, local or external.
type domainInfo struct {
	realm, workgroup string
	nameservers      []string
	joinSecret       string // Secret name with join credentials
	joinUserKey      string // username key (empty: default Administrator)
	joinPassKey      string // password key
	createComputer   string // net ads join createcomputer= path (S-08), empty = domain default
	adminJoin        bool   // true when joining as Administrator (Detached, or the escape-hatch annotation)
}

func (r *SambaFileServerReconciler) resolveDomain(ctx context.Context, fs *sambav1.SambaFileServer) (*domainInfo, string, error) {
	if fs.Spec.ExternalDomain != nil {
		e := fs.Spec.ExternalDomain
		return &domainInfo{realm: e.Realm, workgroup: e.NetbiosName, nameservers: e.DCAddresses,
			joinSecret: e.JoinSecretRef.Name, joinUserKey: "username", joinPassKey: "password"}, "", nil
	}
	d := &sambav1.SambaDomain{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: fs.Namespace, Name: fs.Spec.DomainRef.Name}, d); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Sprintf("SambaDomain %s not found", fs.Spec.DomainRef.Name), nil
		}
		return nil, "", err
	}
	if !meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionReady) || len(d.Status.DomainControllers) == 0 {
		return nil, fmt.Sprintf("SambaDomain %s is not ready", d.Name), nil
	}
	addr := d.Status.DomainControllers[0].Address
	if addr == "" {
		return nil, fmt.Sprintf("SambaDomain %s has no address yet", d.Name), nil
	}
	base := domainInfo{realm: d.Spec.Realm, workgroup: d.Spec.NetbiosName, nameservers: []string{addr}}
	// S-08: a Managed domain joins members through the dedicated, least-privilege joiner account. The
	// Administrator credential is used only in Detached mode (no agent to run the join infra), or when the
	// escape-hatch annotation forces it — an explicit, visible rollback, never a silent fallback.
	if resources.Managed(d) && fs.Annotations[sambav1.AnnotationJoinWithAdmin] != "true" {
		if !d.Status.JoinInfraReady {
			return nil, "waiting for the dedicated join infrastructure (join account and Secret) to be ready", nil
		}
		base.joinSecret = resources.JoinSecretName(d)
		base.joinUserKey, base.joinPassKey = "username", "password"
		base.createComputer = d.Status.JoinAccountPath
		return &base, "", nil
	}
	base.joinSecret, base.joinPassKey, base.adminJoin = resources.AdminSecretName(d), resources.AdminSecretKey(d), true
	return &base, "", nil
}

func (r *SambaFileServerReconciler) reconcile(ctx context.Context, fs *sambav1.SambaFileServer) (ctrl.Result, error) {
	info, waitMsg, err := r.resolveDomain(ctx, fs)
	if err != nil {
		return ctrl.Result{}, err
	}
	if waitMsg != "" {
		r.notReady(fs, sambav1.ReasonDomainUnreachable, waitMsg)
		return ctrl.Result{RequeueAfter: wait5s}, nil
	}
	fs.Status.Realm = info.realm
	// The AD identity of the member, decoupled from the Kubernetes object name (the pod is <domain>-fs-<name>,
	// the machine account is <name> uppercased). Published so admins can map the two without an exec.
	fs.Status.Hostname = fs.Name + "." + strings.ToLower(info.realm)
	fs.Status.NetbiosName = strings.ToUpper(fs.Name)
	if info.adminJoin {
		// Visible, not silent (S-08): the member joins with the Administrator credential (Detached domain, or
		// the escape-hatch annotation), not the delegated least-privilege join account.
		r.Recorder.Eventf(fs, nil, corev1.EventTypeWarning, "AdministratorJoin", "AdministratorJoin",
			"joining %s with the Administrator credential, not the delegated join account (Detached domain or %s annotation)", info.realm, sambav1.AnnotationJoinWithAdmin)
	}

	member := resources.FSMemberConfig(fs, info.realm, info.workgroup)
	smbConf, weak, err := samba.RenderMember(member)
	if err != nil {
		r.notReady(fs, ReasonInvalidConfiguration, err.Error())
		return ctrl.Result{}, nil
	}
	if len(weak) > 0 {
		var names []string
		for _, w := range weak {
			names = append(names, w.String())
		}
		meta.SetStatusCondition(&fs.Status.Conditions, metav1.Condition{Type: sambav1.ConditionSecurityProfileWeakened,
			Status: metav1.ConditionTrue, Reason: ReasonWeakened, Message: strings.Join(names, ", "), ObservedGeneration: fs.Generation})
	} else {
		meta.SetStatusCondition(&fs.Status.Conditions, metav1.Condition{Type: sambav1.ConditionSecurityProfileWeakened,
			Status: metav1.ConditionFalse, Reason: ReasonNotWeakened, ObservedGeneration: fs.Generation})
	}

	// The [global] section, rendered without share stanzas, drives the restart decision: a share's ACL
	// change leaves it unchanged and is hot-reloaded by the member instead of recreating the pod.
	globalMember := member
	globalMember.Shares = nil
	globalConf, _, gerr := samba.RenderMember(globalMember)
	if gerr != nil {
		globalConf = smbConf
	}

	// Service (stable address clients use).
	svc := &corev1.Service{Name: resources.FSName(fs), Namespace: fs.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
		resources.MutateFSService(fs, svc)
		return controllerutil.SetControllerReference(fs, svc, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("service: %w", err)
	}
	address := resources.FSServiceAddress(fs, svc)
	if address == "" {
		r.notReady(fs, sambav1.ReasonDomainUnreachable, "waiting for the file server Service to get an address")
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	fs.Status.Address = address

	// Volumes: state (keeps the machine account) and one per share. Share volumes are not owned by the
	// SambaFileServer, so the data survives its deletion.
	for _, pvc := range append([]*corev1.PersistentVolumeClaim{resources.FSStatePVC(fs)}, sharePVCs(fs)...) {
		cur := &corev1.PersistentVolumeClaim{}
		err := r.Get(ctx, client.ObjectKeyFromObject(pvc), cur)
		if apierrors.IsNotFound(err) {
			if strings.HasSuffix(pvc.Name, "-state") {
				_ = controllerutil.SetControllerReference(fs, pvc, r.Scheme)
			}
			if err := r.Create(ctx, pvc); err != nil {
				return ctrl.Result{}, fmt.Errorf("pvc %s: %w", pvc.Name, err)
			}
		} else if err != nil {
			return ctrl.Result{}, err
		}
	}

	// ConfigMap.
	// The join pins its KDC to the DC it joins (the first nameserver), not SRV discovery — see joinKrb5Conf.
	seedAddr := ""
	if len(info.nameservers) > 0 {
		seedAddr = info.nameservers[0]
	}
	cm := &corev1.ConfigMap{Name: resources.FSConfigMapName(fs), Namespace: fs.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		want := resources.FSConfigMap(fs, smbConf, info.realm, info.workgroup, address, info.createComputer, seedAddr)
		cm.Labels, cm.Data = want.Labels, want.Data
		return controllerutil.SetControllerReference(fs, cm, r.Scheme)
	}); err != nil {
		return ctrl.Result{}, fmt.Errorf("configmap: %w", err)
	}

	joined := meta.IsStatusConditionTrue(fs.Status.Conditions, sambav1.FileServerConditionJoined)
	pod, res, err := r.ensurePod(ctx, fs, resources.FSPodInputs{
		Image: r.DefaultImage, AgentImage: r.AgentImage, RestartConf: globalConf, Nameservers: info.nameservers, Realm: info.realm,
		Bootstrap: !joined, JoinSecret: info.joinSecret, JoinUserKey: info.joinUserKey, JoinPassKey: info.joinPassKey,
	})
	if pod == nil || err != nil {
		return res, err
	}
	if pod.Status.PodIP == "" {
		r.notReady(fs, ReasonWaitingForPod, "waiting for the file server pod to get an IP")
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	st, err := r.Agent.Status(ctx, pod)
	if err != nil {
		r.notReady(fs, ReasonWaitingForPod, fmt.Sprintf("waiting for the agent of %s: %v", pod.Name, err))
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	// A member that reports WaitingForBootstrap while we still consider it Joined has lost its state (e.g. its
	// state PVC): the sticky Joined condition kept Bootstrap off, so it can never rejoin on its own. Flip
	// Joined to false to re-enable bootstrap; the DC agent then clears the stale (neutralized) account so the
	// join succeeds (S-08 2b, state-loss rejoin).
	if st.Phase == agent.PhaseWaitingForBootstrap && joined {
		meta.SetStatusCondition(&fs.Status.Conditions, metav1.Condition{Type: sambav1.FileServerConditionJoined,
			Status: metav1.ConditionFalse, Reason: sambav1.ReasonJoining, Message: "member lost its state; re-bootstrapping", ObservedGeneration: fs.Generation})
		r.notReady(fs, sambav1.ReasonJoining, "re-enabling bootstrap after state loss")
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	if st.Phase == agent.PhaseFailed {
		r.notReady(fs, sambav1.ReasonJoinSecretMissing, st.Reason+": "+st.Error)
		return ctrl.Result{RequeueAfter: wait}, nil
	}
	if st.Phase != agent.PhaseRunning {
		r.notReady(fs, sambav1.ReasonJoining, fmt.Sprintf("agent of %s: %s", pod.Name, st.Phase))
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	// Running implies joined.
	if !joined {
		r.Recorder.Eventf(fs, nil, corev1.EventTypeNormal, sambav1.ReasonJoined, sambav1.ReasonJoined, "file server joined %s", info.realm)
	}
	meta.SetStatusCondition(&fs.Status.Conditions, metav1.Condition{Type: sambav1.FileServerConditionJoined,
		Status: metav1.ConditionTrue, Reason: sambav1.ReasonJoined, Message: "member of " + info.realm, ObservedGeneration: fs.Generation})
	fs.Status.Shares = st.Shares
	// ConfigApplied is reported apart from Ready: a pending ACL hot-reload must not drop the pod from the
	// Service. The member reports the hash of its live config; compare it to what we published.
	desiredCfg := resources.FSConfigHash(smbConf, resources.FSSharesJSON(fs))
	configApplied := st.DirectoryError == "" && st.AppliedConfigHash == desiredCfg
	switch {
	case st.DirectoryError != "":
		meta.SetStatusCondition(&fs.Status.Conditions, metav1.Condition{Type: sambav1.FileServerConditionConfigApplied,
			Status: metav1.ConditionFalse, Reason: sambav1.ReasonConfigError, Message: st.DirectoryError, ObservedGeneration: fs.Generation})
	case configApplied:
		meta.SetStatusCondition(&fs.Status.Conditions, metav1.Condition{Type: sambav1.FileServerConditionConfigApplied,
			Status: metav1.ConditionTrue, Reason: sambav1.ReasonConfigApplied, Message: "live config matches spec", ObservedGeneration: fs.Generation})
	default:
		meta.SetStatusCondition(&fs.Status.Conditions, metav1.Condition{Type: sambav1.FileServerConditionConfigApplied,
			Status: metav1.ConditionFalse, Reason: sambav1.ReasonApplyingConfig, Message: "member is applying the latest config", ObservedGeneration: fs.Generation})
	}
	if !podReady(pod) {
		r.notReady(fs, ReasonWaitingForPod, "file server pod not ready yet")
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	meta.SetStatusCondition(&fs.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue,
		Reason: ReasonReady, Message: "file server ready", ObservedGeneration: fs.Generation})
	if !configApplied {
		return ctrl.Result{RequeueAfter: wait}, nil // re-check soon while the hot-reload propagates
	}
	return ctrl.Result{RequeueAfter: time.Minute}, nil
}

func sharePVCs(fs *sambav1.SambaFileServer) []*corev1.PersistentVolumeClaim {
	out := make([]*corev1.PersistentVolumeClaim, 0, len(fs.Spec.Shares))
	for _, sh := range fs.Spec.Shares {
		out = append(out, resources.FSSharePVC(fs, sh))
	}
	return out
}

func (r *SambaFileServerReconciler) ensurePod(ctx context.Context, fs *sambav1.SambaFileServer, in resources.FSPodInputs) (*corev1.Pod, ctrl.Result, error) {
	want := resources.FSPod(fs, in)
	pod := &corev1.Pod{}
	err := r.Get(ctx, client.ObjectKeyFromObject(want), pod)
	setHibernated(&fs.Status.Conditions, fs.Spec.Hibernation, fs.Generation)
	if fs.Spec.Hibernation { // delete the pod (share PVCs are kept), do not recreate while parked
		if err == nil {
			if derr := client.IgnoreNotFound(r.Delete(ctx, pod)); derr != nil {
				return nil, ctrl.Result{}, derr
			}
		}
		r.notReady(fs, "Hibernated", "spec.hibernation is set: file server pod removed, PVCs kept")
		return nil, ctrl.Result{}, nil
	}
	if apierrors.IsNotFound(err) {
		if err := controllerutil.SetControllerReference(fs, want, r.Scheme); err != nil {
			return nil, ctrl.Result{}, err
		}
		if err := r.Create(ctx, want); err != nil {
			return nil, ctrl.Result{}, fmt.Errorf("create pod: %w", err)
		}
		r.notReady(fs, ReasonWaitingForPod, "file server pod created")
		return nil, ctrl.Result{RequeueAfter: shortWait}, nil
	}
	if err != nil {
		return nil, ctrl.Result{}, err
	}
	if !pod.DeletionTimestamp.IsZero() {
		r.notReady(fs, ReasonWaitingForPod, "file server pod terminating")
		return nil, ctrl.Result{RequeueAfter: shortWait}, nil
	}
	if pod.Annotations[resources.AnnotationSpecHash] != want.Annotations[resources.AnnotationSpecHash] {
		r.Recorder.Eventf(fs, nil, corev1.EventTypeNormal, ReasonRestarting, ReasonRestarting, "restart to apply configuration changes")
		if err := r.Delete(ctx, pod); client.IgnoreNotFound(err) != nil {
			return nil, ctrl.Result{}, err
		}
		r.notReady(fs, ReasonRestarting, "file server restarting")
		return nil, ctrl.Result{RequeueAfter: shortWait}, nil
	}
	return pod, ctrl.Result{}, nil
}

func (r *SambaFileServerReconciler) finalize(ctx context.Context, fs *sambav1.SambaFileServer) (ctrl.Result, error) {
	// The DC agent carries FSMachineFinalizer to delete the joined machine account (S-08). If the domain is
	// gone, being deleted, Detached, or external, the agent will never run that cleanup (no writer, or not
	// ours), so its finalizer would wedge this deletion forever — remove it operator-side (R-07). The AD
	// account is then either gone with the domain or left to the admin.
	if controllerutil.ContainsFinalizer(fs, sambav1.FSMachineFinalizer) && r.agentCleanupUnavailable(ctx, fs) {
		controllerutil.RemoveFinalizer(fs, sambav1.FSMachineFinalizer)
		if err := r.Update(ctx, fs); err != nil {
			return ctrl.Result{}, err
		}
	}
	if !controllerutil.ContainsFinalizer(fs, sambav1.FileServerFinalizer) {
		return ctrl.Result{}, nil
	}
	// Share PVCs are not owned, so they survive by default (ReclaimPolicy Retain) — the file server's data
	// outlives the CR, like a DC volume. A share whose storage.reclaimPolicy is Delete is removed here instead.
	// Other objects (pod, service, configmap, state PVC) are garbage-collected via their owner references.
	for _, sh := range fs.Spec.Shares {
		if sh.Storage.ReclaimPolicy != sambav1.ReclaimDelete {
			continue
		}
		pvc := &corev1.PersistentVolumeClaim{Name: resources.FSSharePVCName(fs, sh.Name), Namespace: fs.Namespace}
		if err := r.Delete(ctx, pvc); err != nil && !apierrors.IsNotFound(err) {
			return ctrl.Result{}, fmt.Errorf("delete share pvc %s (reclaimPolicy Delete): %w", pvc.Name, err)
		}
	}
	controllerutil.RemoveFinalizer(fs, sambav1.FileServerFinalizer)
	metrics.ForgetComponent("fileserver", fs.Namespace, fs.Name)
	return ctrl.Result{}, r.Update(ctx, fs)
}

// agentCleanupUnavailable reports whether no DC agent will ever run the machine-account cleanup for this
// file server: it joins an external domain (the agent never touches those), or its Managed domain is gone,
// being deleted, or has become Detached. In those cases the operator must not wait on the agent's finalizer.
func (r *SambaFileServerReconciler) agentCleanupUnavailable(ctx context.Context, fs *sambav1.SambaFileServer) bool {
	if fs.Spec.ExternalDomain != nil || fs.Spec.DomainRef == nil {
		return true
	}
	d := &sambav1.SambaDomain{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: fs.Namespace, Name: fs.Spec.DomainRef.Name}, d); err != nil {
		return apierrors.IsNotFound(err)
	}
	return !d.DeletionTimestamp.IsZero() || !resources.Managed(d)
}

const wait5s = 5 * time.Second

// SetupWithManager sets up the controller with the Manager.
func (r *SambaFileServerReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaFileServer{}).
		Owns(&corev1.Pod{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&corev1.PersistentVolumeClaim{}).
		Named("sambafileserver").
		Complete(r)
}
