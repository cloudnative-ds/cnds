package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/resources"
)

// SambaGMSAKeytabReconciler deploys the keytab provider for a SambaGMSA whose spec.keytab is set: a pod that
// joins the domain (its machine account is an authorized viewer) and writes the gMSA keytab to a Secret for
// Linux consumers to mount. The AD object itself is provisioned by the in-DC agent; this
// controller only owns the delivery workload and never writes the SambaGMSA status (the agent owns it).
type SambaGMSAKeytabReconciler struct {
	client.Client
	Scheme     *runtime.Scheme
	AgentImage string
	DCImage    string
}

// +kubebuilder:rbac:groups=cnds.dev,resources=sambagmsas,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=serviceaccounts;configmaps,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles;rolebindings,verbs=get;list;watch;create;update;patch;delete
// The operator must not read credential Secrets: it only creates the empty keytab Secret the
// provider fills, so it has no list/watch on Secrets and never caches them.
// +kubebuilder:rbac:groups="",resources=secrets,verbs=create;delete

func (r *SambaGMSAKeytabReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	g := &sambav1.SambaGMSA{}
	if err := r.Get(ctx, req.NamespacedName, g); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if g.Spec.Keytab == nil {
		// Delivery disabled: tear down any provider resources (owner refs also cascade on gMSA deletion).
		return ctrl.Result{}, r.deleteProvider(ctx, g)
	}
	if err := r.reconcile(ctx, g); err != nil {
		if _, ok := err.(notReadyErr); ok {
			return ctrl.Result{RequeueAfter: 5 * time.Second}, nil
		}
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

func (r *SambaGMSAKeytabReconciler) reconcile(ctx context.Context, g *sambav1.SambaGMSA) error {
	in, err := r.buildInputs(ctx, g)
	if err != nil {
		return err
	}
	own := func(o client.Object) error { return controllerutil.SetControllerReference(g, o, r.Scheme) }

	// The operator does not touch the keytab Secret: the provider creates it (delete+create) and stamps the
	// owner reference itself, so the operator needs no Secret read/write/get at all.
	sa := resources.GMSAProviderSA(g)
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, sa, func() error { return own(sa) }); err != nil {
		return fmt.Errorf("service account: %w", err)
	}
	role := resources.GMSAProviderRole(g)
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, role, func() error {
		role.Rules = resources.GMSAProviderRole(g).Rules
		return own(role)
	}); err != nil {
		return fmt.Errorf("role: %w", err)
	}
	rb := resources.GMSAProviderBinding(g)
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, rb, func() error {
		want := resources.GMSAProviderBinding(g)
		rb.RoleRef, rb.Subjects = want.RoleRef, want.Subjects
		return own(rb)
	}); err != nil {
		return fmt.Errorf("role binding: %w", err)
	}
	cm := resources.GMSAMemberConfigMap(g, in)
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		cm.Data = resources.GMSAMemberConfigMap(g, in).Data
		return own(cm)
	}); err != nil {
		return fmt.Errorf("member config map: %w", err)
	}
	dep := &appsv1.Deployment{Name: resources.GMSAName(g), Namespace: g.Namespace}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, dep, func() error {
		want := resources.GMSAProviderDeployment(g, in, in.JoinSecret, in.JoinUserKey, in.JoinPassKey)
		dep.Labels = want.Labels
		dep.Spec.Replicas = want.Spec.Replicas
		dep.Spec.Selector = want.Spec.Selector
		dep.Spec.Template = want.Spec.Template
		return own(dep)
	}); err != nil {
		return fmt.Errorf("provider deployment: %w", err)
	}
	return nil
}

func (r *SambaGMSAKeytabReconciler) deleteProvider(ctx context.Context, g *sambav1.SambaGMSA) error {
	for _, o := range []client.Object{
		&appsv1.Deployment{Name: resources.GMSAName(g), Namespace: g.Namespace},
		&corev1.ConfigMap{Name: resources.GMSAName(g) + "-member", Namespace: g.Namespace},
		&rbacv1.RoleBinding{Name: resources.GMSAName(g), Namespace: g.Namespace},
		&rbacv1.Role{Name: resources.GMSAName(g), Namespace: g.Namespace},
		&corev1.ServiceAccount{Name: resources.GMSAName(g), Namespace: g.Namespace},
		&corev1.Secret{Name: g.KeytabSecretName(), Namespace: g.Namespace},
	} {
		if err := r.Delete(ctx, o); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}

func (r *SambaGMSAKeytabReconciler) buildInputs(ctx context.Context, g *sambav1.SambaGMSA) (resources.GMSAProviderInputs, error) {
	in := resources.GMSAProviderInputs{AgentImage: r.AgentImage, DCImage: r.DCImage}
	if g.Spec.Keytab.JoinSecretRef.Name == "" {
		return in, notReadyErr("spec.keytab.joinSecretRef is required")
	}
	d := &sambav1.SambaDomain{}
	if err := r.Get(ctx, types.NamespacedName{Namespace: g.Namespace, Name: g.Spec.DomainRef.Name}, d); err != nil {
		if apierrors.IsNotFound(err) {
			return in, notReadyErr("SambaDomain " + g.Spec.DomainRef.Name + " not found")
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
	zone := resources.Zone(d)
	dnsHost := g.Spec.DNSHostName
	if dnsHost == "" {
		dnsHost = strings.ToLower(g.Name) + "." + zone
	}
	passKey := g.Spec.Keytab.JoinPasswordKey
	if passKey == "" {
		passKey = "password"
	}
	in.Realm = d.Spec.Realm
	in.Workgroup = d.Spec.NetbiosName
	in.KDC = addr
	in.DCFQDN = resources.DCFQDN(d, resources.PrimaryDC(d))
	in.DNSHost = dnsHost
	in.Account = g.Name + "$"
	in.GMSADN = "CN=" + g.Name + ",CN=Managed Service Accounts," + realmToBaseDN(d.Spec.Realm)
	in.OwnerUID = string(g.UID)
	in.OwnerName = g.Name
	in.JoinSecret = g.Spec.Keytab.JoinSecretRef.Name
	in.JoinUserKey = g.Spec.Keytab.JoinUsernameKey
	in.JoinPassKey = passKey
	return in, nil
}

// realmToBaseDN turns GM.CNDS.TEST into DC=gm,DC=cnds,DC=test.
func realmToBaseDN(realm string) string {
	parts := strings.Split(strings.ToLower(realm), ".")
	for i, p := range parts {
		parts[i] = "DC=" + p
	}
	return strings.Join(parts, ",")
}

// SetupWithManager sets up the controller with the Manager.
func (r *SambaGMSAKeytabReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&sambav1.SambaGMSA{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&corev1.ServiceAccount{}).
		Owns(&rbacv1.Role{}).
		Owns(&rbacv1.RoleBinding{}).
		Named("sambagmsa-keytab").
		Complete(r)
}
