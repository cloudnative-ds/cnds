package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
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

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/metrics"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

// SambaRadiusReconciler deploys a FreeRADIUS server (EAP-TLS) from a SambaRadius resource.
type SambaRadiusReconciler struct {
	client.Client
	Scheme      *runtime.Scheme
	RadiusImage string
	AgentImage  string
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambaradiuses,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cnds.dev,resources=sambaradiuses/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates,verbs=get;list;watch;create;update;patch;delete

func (r *SambaRadiusReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	sr := &sambav1.SambaRadius{}
	if err := r.Get(ctx, req.NamespacedName, sr); err != nil {
		if apierrors.IsNotFound(err) {
			metrics.ForgetComponent("radius", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	defer func() { metrics.RecordComponent("radius", sr.Namespace, sr.Name, sr.Status.Conditions) }()
	before := sr.Status.DeepCopy()
	err := r.reconcile(ctx, sr)
	setReady(&sr.Status.Conditions, sr.Generation, err)
	sr.Status.ObservedGeneration = sr.Generation
	if !equality.Semantic.DeepEqual(before, &sr.Status) {
		if uerr := r.Status().Update(ctx, sr); uerr != nil {
			if apierrors.IsConflict(uerr) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, uerr
		}
	}
	if _, ok := err.(notReadyErr); ok {
		return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
	}
	return ctrl.Result{}, err
}

func (r *SambaRadiusReconciler) reconcile(ctx context.Context, sr *sambav1.SambaRadius) error {
	in, err := r.buildInputs(ctx, sr)
	if err != nil {
		return err
	}
	if in.NeedsJoin {
		mcm := resources.RadiusMemberConfigMap(sr, in)
		if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, mcm, func() error {
			mcm.Data = resources.RadiusMemberConfigMap(sr, in).Data
			mcm.Labels = resources.RadiusLabels(sr)
			return controllerutil.SetControllerReference(sr, mcm, r.Scheme)
		}); err != nil {
			return fmt.Errorf("member config map: %w", err)
		}
	}
	// Server certificate (cert-manager): created once, owned by the SambaRadius.
	cert := resources.RadiusCertificate(sr)
	if err := controllerutil.SetControllerReference(sr, cert, r.Scheme); err != nil {
		return err
	}
	existing := cert.DeepCopy()
	if err := r.Get(ctx, client.ObjectKeyFromObject(cert), existing); apierrors.IsNotFound(err) {
		if err := r.Create(ctx, cert); err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("create server certificate: %w", err)
		}
	} else if err != nil {
		return err
	}

	cm := resources.RadiusClientsConfigMap(sr)
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		cm.Data = resources.RadiusClientsConfigMap(sr).Data
		cm.Labels = resources.RadiusLabels(sr)
		return controllerutil.SetControllerReference(sr, cm, r.Scheme)
	}); err != nil {
		return fmt.Errorf("clients config map: %w", err)
	}

	svc := resources.RadiusService(sr)
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, svc, func() error {
		want := resources.RadiusService(sr)
		svc.Labels = want.Labels
		svc.Spec.Type = want.Spec.Type
		svc.Spec.Selector = want.Spec.Selector
		svc.Spec.Ports = want.Spec.Ports
		return controllerutil.SetControllerReference(sr, svc, r.Scheme)
	}); err != nil {
		return fmt.Errorf("service: %w", err)
	}

	dep := &appsv1.Deployment{Name: resources.RadiusName(sr), Namespace: sr.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, dep, func() error {
		want := resources.RadiusDeployment(sr, in)
		dep.Labels = want.Labels
		dep.Spec.Replicas = hibReplicas(sr.Spec.Hibernation, want.Spec.Replicas)
		dep.Spec.Selector = want.Spec.Selector
		dep.Spec.Template = want.Spec.Template
		return controllerutil.SetControllerReference(sr, dep, r.Scheme)
	}); err != nil {
		return fmt.Errorf("deployment: %w", err)
	}
	setHibernated(&sr.Status.Conditions, sr.Spec.Hibernation, sr.Generation)
	if sr.Spec.Hibernation { // scaled to zero above; the Deployment, Service and config stay
		return nil
	}

	// Endpoint for status.
	cur := &corev1.Service{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: sr.Namespace, Name: resources.RadiusName(sr)}, cur); err == nil {
		sr.Status.Endpoint = radiusEndpoint(cur)
	}
	// Visible weakening when a method relies on NTLM (PEAP-MSCHAPv2), like the SMB/LDAP overrides.
	meta.SetStatusCondition(&sr.Status.Conditions, weakenedCondition(sr))
	// Readiness from the Deployment.
	live := &appsv1.Deployment{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: sr.Namespace, Name: resources.RadiusName(sr)}, live); err != nil {
		return err
	}
	if live.Status.AvailableReplicas < 1 {
		return notReadyErr("RADIUS server not available yet")
	}
	return nil
}

func radiusEndpoint(svc *corev1.Service) string {
	if svc.Spec.Type == corev1.ServiceTypeLoadBalancer && len(svc.Status.LoadBalancer.Ingress) > 0 {
		ing := svc.Status.LoadBalancer.Ingress[0]
		if ing.IP != "" {
			return ing.IP + ":1812"
		}
		return ing.Hostname + ":1812"
	}
	if svc.Spec.ClusterIP != "" && svc.Spec.ClusterIP != "None" {
		return svc.Spec.ClusterIP + ":1812"
	}
	return svc.Name
}

// notReadyErr marks a transient not-ready state (requeue, Ready=False) without being a hard error.
type notReadyErr string

func (e notReadyErr) Error() string { return string(e) }

func setReady(conds *[]metav1.Condition, gen int64, err error) {
	c := metav1.Condition{Type: "Ready", ObservedGeneration: gen, Status: metav1.ConditionTrue, Reason: "Available", Message: "RADIUS server is available"}
	if err != nil {
		c.Status = metav1.ConditionFalse
		if _, ok := err.(notReadyErr); ok {
			c.Reason, c.Message = "Progressing", err.Error()
		} else {
			c.Reason, c.Message = "Error", err.Error()
		}
	}
	meta.SetStatusCondition(conds, c)
}

// SetupWithManager sets up the controller with the Manager.
func (r *SambaRadiusReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaRadius{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Named("sambaradius").
		Complete(r)
}

func (r *SambaRadiusReconciler) buildInputs(ctx context.Context, sr *sambav1.SambaRadius) (resources.RadiusInputs, error) {
	in := resources.RadiusInputs{Image: r.RadiusImage, AgentImage: r.AgentImage}
	if !sr.Spec.NeedsJoin() {
		return in, nil
	}
	if sr.Spec.Join == nil {
		return in, notReadyErr("a password method (ttls-pap/peap-mschapv2) requires spec.join")
	}
	d := &sambav1.SambaDomain{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: sr.Namespace, Name: sr.Spec.DomainRef.Name}, d); err != nil {
		if apierrors.IsNotFound(err) {
			return in, notReadyErr("SambaDomain " + sr.Spec.DomainRef.Name + " not found")
		}
		return in, err
	}
	if !meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionReady) || len(d.Status.DomainControllers) == 0 {
		return in, notReadyErr("SambaDomain " + d.Name + " is not ready")
	}
	addr := d.Status.DomainControllers[0].Address
	if addr == "" {
		return in, notReadyErr("SambaDomain " + d.Name + " has no address yet")
	}
	nb := radiusNetbios(sr.Name)
	passKey := sr.Spec.Join.PasswordKey
	if passKey == "" {
		passKey = "password"
	}
	in.NeedsJoin = true
	in.Realm = d.Spec.Realm
	in.Workgroup = d.Spec.NetbiosName
	in.KDC = addr
	in.NetbiosName = nb
	in.ServicePrincipal = "host/" + strings.ToLower(nb) + "." + strings.ToLower(d.Spec.Realm)
	in.JoinSecret = sr.Spec.Join.SecretRef.Name
	in.JoinUserKey = sr.Spec.Join.UsernameKey
	in.JoinPassKey = passKey
	return in, nil
}

// radiusNetbios derives a NetBIOS machine name (<=15 chars, alphanumerics) from the resource name.
func radiusNetbios(name string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
		if b.Len() >= 15 {
			break
		}
	}
	if b.Len() == 0 {
		return "RADIUS"
	}
	return b.String()
}

func weakenedCondition(sr *sambav1.SambaRadius) metav1.Condition {
	c := metav1.Condition{Type: "SecurityProfileWeakened", ObservedGeneration: sr.Generation, Status: metav1.ConditionFalse, Reason: "Strong", Message: "no weakening method enabled"}
	if sr.Spec.Weakens() {
		c.Status, c.Reason, c.Message = metav1.ConditionTrue, "NTLMMethod", "PEAP-MSCHAPv2 requires NTLM, which weakens the security profile"
	}
	return c
}
