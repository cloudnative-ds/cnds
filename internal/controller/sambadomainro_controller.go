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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/recorder"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/resources"
	"github.com/cloudnative-ds/cnds/internal/samba"
)

// rodcSetName is the internal DCSet name of the synthesised SambaDomain backing a SambaDomainRO. Pods are
// named <ro>-rodc-<n>. It is read-only, so it never holds FSMO and is excluded from role distribution.
const rodcSetName = "rodc"

// rodcJoinFinalizer lets the controller tear down the short-lived RODC-join request (the annotation on the
// source domain and the materialized credential Secret) when a SambaDomainRO is deleted before its RODC has
// finished joining.
const rodcJoinFinalizer = "sambadomainro.cnds.dev/rodc-join"

// SambaDomainROReconciler stands up Read-Only Domain Controllers that replicate a REMOTE read-write domain
// (edge/branch site). It synthesises an internal SambaDomain (a single read-only DC set pointed at the
// remote source) and reuses the DC resource builders, so an RODC pod is a DC pod that the agent joins as
// RODC (Bootstrap.ReadOnly) using the provided join Secret, over Kerberos (ntlm auth = disabled; the image
// carries the join.py patch). It is directory-Detached: the operator writes nothing to the remote directory.
type SambaDomainROReconciler struct {
	client.Client
	Scheme       *runtime.Scheme
	Recorder     recorder.EventRecorder
	DefaultImage string
	// ChronyImage is the dedicated chrony (signed MS-SNTP) sidecar image.
	ChronyImage string
	AgentImage  string
	ClusterDNS  string
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomainros,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomainros/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomainros/finalizers,verbs=update
// Correlate an RODC to its cnds-managed source domain and flag the short-lived RODC-join request on it (B).
// +kubebuilder:rbac:groups=cnds.dev,resources=sambadomains,verbs=get;list;watch;patch
// Delete the materialized RODC-join credential once the join window closes (never read).
// +kubebuilder:rbac:groups="",resources=secrets,verbs=delete

func (r *SambaDomainROReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaDomainRO{}).
		Owns(&corev1.Pod{}).
		Owns(&corev1.PersistentVolumeClaim{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Named("sambadomainro").
		Complete(r)
}

func (r *SambaDomainROReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ro := &sambav1.SambaDomainRO{}
	if err := r.Get(ctx, req.NamespacedName, ro); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !ro.DeletionTimestamp.IsZero() {
		// Owner references garbage-collect the Pods/PVCs/Services/ConfigMaps. Removing the RODC's directory
		// metadata on the remote DC (remove-other-dead-server from a survivor) is a follow-up; for now the
		// pod stopping leaves a dead RODC the remote admin can clean, as documented. Here we only drop the
		// short-lived join request + credential (if a Managed source was auto-provisioning it).
		if controllerutil.ContainsFinalizer(ro, rodcJoinFinalizer) {
			if err := r.cleanupRODCJoin(ctx, ro); err != nil {
				return ctrl.Result{}, err
			}
			controllerutil.RemoveFinalizer(ro, rodcJoinFinalizer)
			return ctrl.Result{}, r.Update(ctx, ro)
		}
		return ctrl.Result{}, nil
	}
	if controllerutil.AddFinalizer(ro, rodcJoinFinalizer) {
		return ctrl.Result{RequeueAfter: time.Second}, r.Update(ctx, ro)
	}
	before := ro.Status.DeepCopy()
	ro.Status.ObservedGeneration = ro.Generation
	ro.Status.SourceRealm = strings.ToUpper(ro.Spec.Source.Realm)

	res, err := r.reconcile(ctx, ro)

	if !equality.Semantic.DeepEqual(before, &ro.Status) {
		if uerr := r.Status().Update(ctx, ro); uerr != nil {
			if apierrors.IsConflict(uerr) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, uerr
		}
	}
	return res, err
}

func (r *SambaDomainROReconciler) reconcile(ctx context.Context, ro *sambav1.SambaDomainRO) (ctrl.Result, error) {
	if len(ro.Spec.Source.DCAddresses) == 0 {
		r.setCond(ro, metav1.ConditionFalse, "NoSource", "spec.source.dcAddresses is empty")
		return ctrl.Result{}, nil
	}
	synth := r.synthDomain(ro)

	// Hibernation: free the site's compute, keep its state. Reflect it on the Hibernated condition in both
	// directions, then short-circuit while parked.
	setHibernated(&ro.Status.Conditions, ro.Spec.Hibernation, ro.Generation)
	if ro.Spec.Hibernation {
		return r.reconcileHibernatedRO(ctx, ro, synth)
	}

	seed := ro.Spec.Source.DCAddresses[0]

	// Effective join credential. If the admin supplied a joinSecretRef, use it (external source, or explicit).
	// Otherwise, when the source is a cnds-managed domain co-located in this namespace, the operator
	// auto-provisions a short-lived Administrator credential for the RODC join window (B): the source's PDC
	// agent materializes it from the annotation we set below, and we delete it once the RODC has joined.
	joinSecretName := ro.Spec.Source.JoinSecretRef.Name
	src, managed := r.managedSource(ctx, ro)
	// Samba refuses to start a DC whose smb.conf 'ad dc functional level' is below the domain's. The RODC must
	// claim at least the source domain's level, otherwise the daemon exits with "failed to prime database".
	// For a co-located managed source, inherit it from the live SambaDomain; for an external source the
	// operator cannot introspect the remote domain, so the admin declares it on spec.functionalLevel.
	if synth.Spec.FunctionalLevel == "" {
		if managed && src != nil {
			synth.Spec.FunctionalLevel = src.Spec.FunctionalLevel
		} else {
			synth.Spec.FunctionalLevel = ro.Spec.FunctionalLevel
		}
	}
	autoJoin := false
	if joinSecretName == "" {
		if !managed {
			r.setCond(ro, metav1.ConditionFalse, "JoinSecretRequired",
				"spec.source.joinSecretRef is required for an external source")
			return ctrl.Result{}, nil
		}
		joinSecretName = sambav1.RODCJoinSecretName(ro.Name)
		autoJoin = true
	}

	var rodcs []sambav1.RODCStatus
	allReady := true
	for _, inst := range resources.Instances(synth) {
		name := resources.DCName(synth, inst)

		// Service (exposes the RODC to edge clients; its address is what the RODC registers for itself).
		svc := &corev1.Service{Name: name, Namespace: ro.Namespace}
		if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
			resources.MutateDCService(synth, inst, svc)
			return controllerutil.SetControllerReference(ro, svc, r.Scheme)
		}); err != nil {
			return ctrl.Result{}, fmt.Errorf("RODC service %s: %w", name, err)
		}
		address := resources.ServiceAddress(synth, svc)
		if address == "" {
			r.setCond(ro, metav1.ConditionFalse, "WaitingForAddress", "waiting for an address on service "+name)
			return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
		}

		// smb.conf + bootstrap (ReadOnly=true, source realm) in a ConfigMap.
		cfg := resources.SambaConfig(synth, inst, address, nil)
		smbConf, _, err := samba.Render(cfg)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("render smb.conf: %w", err)
		}
		cm := &corev1.ConfigMap{Name: resources.ConfigMapName(synth, inst), Namespace: ro.Namespace}
		if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
			want := resources.ConfigMap(synth, inst, smbConf, resources.BootstrapJSON(synth, inst, address, seed, cfg))
			cm.Data, cm.Labels = want.Data, want.Labels
			return controllerutil.SetControllerReference(ro, cm, r.Scheme)
		}); err != nil {
			return ctrl.Result{}, fmt.Errorf("RODC configmap: %w", err)
		}

		// LDAPS certificate (cert-manager).
		revision, certReady, err := r.ensureCert(ctx, ro, synth, inst, address)
		if err != nil {
			return ctrl.Result{}, err
		}
		if !certReady {
			r.setCond(ro, metav1.ConditionFalse, "WaitingForCertificate", "waiting for the LDAPS certificate of "+name)
			allReady = false
			continue
		}

		// Data PVC.
		pvc := resources.PVC(synth, inst)
		if err := controllerutil.SetControllerReference(ro, pvc, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
		if err := r.Create(ctx, pvc); err != nil && !apierrors.IsAlreadyExists(err) {
			return ctrl.Result{}, fmt.Errorf("RODC pvc: %w", err)
		}

		// Pod: a DC pod the agent joins as RODC. Bootstrap order "join"; DNS seeded at the remote DC so it
		// resolves the source realm; the join Secret mounted where the agent reads it.
		pod := resources.Pod(synth, inst, resources.PodInputs{
			Image: r.DefaultImage, AgentImage: r.AgentImage, ChronyImage: r.ChronyImage, ClusterDNS: r.ClusterDNS,
			SmbConf: smbConf, TLSRevision: revision, SelfAddress: address,
			Bootstrap: true, Order: "join", SeedDNS: seed, JoinSecret: joinSecretName,
		})
		if err := controllerutil.SetControllerReference(ro, pod, r.Scheme); err != nil {
			return ctrl.Result{}, err
		}
		ready, err := r.ensurePod(ctx, pod)
		if err != nil {
			return ctrl.Result{}, err
		}
		if !ready {
			allReady = false
		}
		rodcs = append(rodcs, sambav1.RODCStatus{Name: name, NetbiosName: strings.ToUpper(resources.DCHostname(synth, inst)), Address: address})
	}

	ro.Status.RODCs = rodcs
	ready := allReady && len(rodcs) > 0
	if ready {
		r.setCond(ro, metav1.ConditionTrue, "Ready", fmt.Sprintf("%d RODC(s) joined and serving %s", len(rodcs), ro.Status.SourceRealm))
	} else {
		r.setCond(ro, metav1.ConditionFalse, "Progressing", "RODC(s) joining/converging")
	}
	if autoJoin {
		// Request the credential while joining; once the RODC is Ready (joined; secrets.tdb persists on the PVC),
		// close the window: drop the annotation and delete the materialized credential. It self-heals on PVC loss.
		if ready {
			if err := r.setRODCJoinRequest(ctx, src, ro.Name, false); err != nil {
				return ctrl.Result{}, err
			}
			if err := r.deleteRODCJoinSecret(ctx, ro); err != nil {
				return ctrl.Result{}, err
			}
		} else if err := r.setRODCJoinRequest(ctx, src, ro.Name, true); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
}

// reconcileHibernatedRO parks the site: it deletes the RODC pods while keeping their PVCs, Services and
// certificates, so clearing spec.hibernation resumes from state without a rejoin. It also drops any
// materialized join credential (no admin credential left standing while paused).
func (r *SambaDomainROReconciler) reconcileHibernatedRO(ctx context.Context, ro *sambav1.SambaDomainRO, synth *sambav1.SambaDomain) (ctrl.Result, error) {
	pending := false
	for _, inst := range resources.Instances(synth) {
		pod := &corev1.Pod{Name: resources.DCName(synth, inst), Namespace: ro.Namespace}
		if err := r.Delete(ctx, pod); err == nil {
			pending = true // deletion just requested; the pod is still terminating
		} else if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, fmt.Errorf("hibernate: delete RODC pod %s: %w", pod.Name, err)
		}
	}
	// No admin credential left materialized while parked: if the source is a co-located managed domain and the
	// join credential was auto-provisioned, drop the pending request and delete the Secret.
	if ro.Spec.Source.JoinSecretRef.Name == "" {
		if src, managed := r.managedSource(ctx, ro); managed && src != nil {
			if err := r.setRODCJoinRequest(ctx, src, ro.Name, false); err != nil {
				return ctrl.Result{}, err
			}
		}
		if err := r.deleteRODCJoinSecret(ctx, ro); err != nil {
			return ctrl.Result{}, err
		}
	}
	ro.Status.RODCs = nil
	r.setCond(ro, metav1.ConditionFalse, "Hibernated",
		"RODC site hibernated: pods removed, PVCs/Services/certificates kept — clear spec.hibernation to resume from state")
	if pending {
		return ctrl.Result{RequeueAfter: shortWait}, nil
	}
	return ctrl.Result{}, nil
}

// synthDomain maps a SambaDomainRO onto an internal SambaDomain with a single read-only DC set pointed at
// the remote source, so the DC resource builders can be reused. It is Detached: no directory management.
func (r *SambaDomainROReconciler) synthDomain(ro *sambav1.SambaDomainRO) *sambav1.SambaDomain {
	return &sambav1.SambaDomain{
		Name: ro.Name, Namespace: ro.Namespace, UID: ro.UID,
		Spec: sambav1.SambaDomainSpec{
			Realm:       ro.Spec.Source.Realm,
			NetbiosName: ro.Spec.Source.NetbiosName,
			Image:       ro.Spec.Image,
			TLS:         ro.Spec.TLS,
			Network:     sambav1.NetworkSpec{DCAddressing: ro.Spec.Addressing},
			Storage:     ro.Spec.Storage,
			Scheduling:  ro.Spec.Scheduling,
			// Management defaults to Detached: the operator never writes to the remote directory from here.
			DCs: []sambav1.DCSet{{
				Name:      rodcSetName,
				Count:     ro.Spec.Count,
				ReadOnly:  true,
				Placement: ro.Spec.Placement,
				Resources: ro.Spec.Resources,
			}},
		},
	}
}

// ensurePod creates the RODC pod, or recreates it when its spec hash changed (image, smb.conf, TLS, …). It
// returns whether the running pod is Ready.
func (r *SambaDomainROReconciler) ensurePod(ctx context.Context, want *corev1.Pod) (bool, error) {
	cur := &corev1.Pod{}
	err := r.Get(ctx, types.NamespacedName{Name: want.Name, Namespace: want.Namespace}, cur)
	if apierrors.IsNotFound(err) {
		if err := r.Create(ctx, want); err != nil && !apierrors.IsAlreadyExists(err) {
			return false, fmt.Errorf("RODC pod: %w", err)
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if cur.Annotations[resources.AnnotationSpecHash] != want.Annotations[resources.AnnotationSpecHash] && cur.DeletionTimestamp.IsZero() {
		if err := r.Delete(ctx, cur); err != nil && !apierrors.IsNotFound(err) {
			return false, fmt.Errorf("RODC pod roll: %w", err)
		}
		return false, nil
	}
	for _, c := range cur.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true, nil
		}
	}
	return false, nil
}

// ensureCert applies the RODC's cert-manager Certificate and returns the issued revision and readiness.
func (r *SambaDomainROReconciler) ensureCert(ctx context.Context, ro *sambav1.SambaDomainRO, synth *sambav1.SambaDomain, inst resources.DCInstance, address string) (string, bool, error) {
	want := resources.Certificate(synth, inst, address)
	cur := &unstructured.Unstructured{}
	cur.SetGroupVersionKind(want.GroupVersionKind())
	err := r.Get(ctx, types.NamespacedName{Name: want.GetName(), Namespace: want.GetNamespace()}, cur)
	if apierrors.IsNotFound(err) {
		_ = controllerutil.SetControllerReference(ro, want, r.Scheme)
		if err := r.Create(ctx, want); err != nil && !apierrors.IsAlreadyExists(err) {
			return "", false, fmt.Errorf("RODC certificate: %w", err)
		}
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	spec, _, _ := unstructured.NestedMap(want.Object, "spec")
	if err := unstructured.SetNestedMap(cur.Object, spec, "spec"); err == nil {
		_ = r.Update(ctx, cur)
	}
	rev, _, _ := unstructured.NestedInt64(cur.Object, "status", "revision")
	conds, _, _ := unstructured.NestedSlice(cur.Object, "status", "conditions")
	ready := false
	for _, c := range conds {
		if m, ok := c.(map[string]any); ok && m["type"] == "Ready" && m["status"] == "True" {
			ready = true
		}
	}
	return fmt.Sprintf("%d", rev), ready, nil
}

// managedSource returns the cnds-managed SambaDomain co-located in the RO's namespace whose realm matches
// the RO's source (and true), or nil/false when the source is external (no local domain serves that realm).
func (r *SambaDomainROReconciler) managedSource(ctx context.Context, ro *sambav1.SambaDomainRO) (*sambav1.SambaDomain, bool) {
	list := &sambav1.SambaDomainList{}
	if err := r.List(ctx, list, client.InNamespace(ro.Namespace)); err != nil {
		return nil, false
	}
	want := strings.ToUpper(ro.Spec.Source.Realm)
	for i := range list.Items {
		if strings.ToUpper(list.Items[i].Spec.Realm) == want {
			return &list.Items[i], true
		}
	}
	return nil, false
}

// setRODCJoinRequest adds or removes the per-RODC annotation on the source domain, so its PDC agent knows to
// materialize (or that it no longer needs) the short-lived join credential. Writes only on change.
func (r *SambaDomainROReconciler) setRODCJoinRequest(ctx context.Context, src *sambav1.SambaDomain, roName string, want bool) error {
	if src == nil {
		return nil
	}
	key := sambav1.RODCJoinAnnotationPrefix + roName
	if _, has := src.Annotations[key]; has == want {
		return nil
	}
	patch := client.MergeFrom(src.DeepCopy())
	if want {
		if src.Annotations == nil {
			src.Annotations = map[string]string{}
		}
		src.Annotations[key] = "requested"
	} else {
		delete(src.Annotations, key)
	}
	return r.Patch(ctx, src, patch)
}

// deleteRODCJoinSecret removes the materialized join credential (idempotent). The operator may delete a Secret
// it must never read.
func (r *SambaDomainROReconciler) deleteRODCJoinSecret(ctx context.Context, ro *sambav1.SambaDomainRO) error {
	s := &corev1.Secret{Name: sambav1.RODCJoinSecretName(ro.Name), Namespace: ro.Namespace}
	return client.IgnoreNotFound(r.Delete(ctx, s))
}

// cleanupRODCJoin drops the join request and credential when the RODC is deleted before it finished joining.
func (r *SambaDomainROReconciler) cleanupRODCJoin(ctx context.Context, ro *sambav1.SambaDomainRO) error {
	if src, managed := r.managedSource(ctx, ro); managed {
		if err := r.setRODCJoinRequest(ctx, src, ro.Name, false); err != nil {
			return err
		}
	}
	return r.deleteRODCJoinSecret(ctx, ro)
}

func (r *SambaDomainROReconciler) setCond(ro *sambav1.SambaDomainRO, s metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&ro.Status.Conditions, metav1.Condition{Type: "Ready", Status: s, Reason: reason, Message: msg, ObservedGeneration: ro.Generation})
}
