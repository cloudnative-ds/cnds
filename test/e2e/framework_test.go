//go:build e2e

// Package e2e runs the acceptance criteria of docs (spec §6) against the test cluster,
// from a toolbox pod acting as a real client. Run through `make e2e`, never by hand on another cluster.
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

const operatorNamespace = "cnds-system"

// Env is the connection to the test cluster, shared by every suite.
type Env struct {
	Config    *rest.Config
	Client    client.Client
	Clientset kubernetes.Interface
	Exec      *podExecutor
	Toolbox   string // image
	Allowed   []string
}

var env *Env

func TestMain(m *testing.M) {
	var err error
	env, err = newEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// newEnv connects to the cluster of $KUBECONFIG and refuses any other than the expected API server (spec §2).
func newEnv() (*Env, error) {
	want := os.Getenv("E2E_API_SERVER")
	if want == "" {
		return nil, fmt.Errorf("E2E_API_SERVER is not set; run through make e2e")
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", os.Getenv("KUBECONFIG"))
	if err != nil {
		return nil, err
	}
	if cfg.Host != want {
		return nil, fmt.Errorf("guard: API server %q is not the test cluster %q", cfg.Host, want)
	}
	sch := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(sch)
	_ = sambav1.AddToScheme(sch)
	c, err := client.New(cfg, client.Options{Scheme: sch})
	if err != nil {
		return nil, err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	tb := os.Getenv("E2E_TOOLBOX_IMAGE")
	if tb == "" {
		return nil, fmt.Errorf("E2E_TOOLBOX_IMAGE is not set")
	}
	return &Env{Config: cfg, Client: c, Clientset: cs, Exec: &podExecutor{Config: cfg, Client: cs},
		Toolbox: tb, Allowed: strings.Fields(os.Getenv("ALLOWED_NODES"))}, nil
}

// Suite is one milestone run: its own namespace, its own CA, its own domains (spec §7).
type Suite struct {
	t        *testing.T
	Name     string
	NS       string
	ctx      context.Context
	start    time.Time
	toolbox  string
	caPEM    string
	cleanups []func()
}

// NewSuite uses the namespace samba-e2e-<milestone>, created with the operator RoleBinding by
// hack/deploy.sh (the operator only watches those namespaces). Leftovers of a
// previous run (E2E_KEEP=1) are cleaned first.
func NewSuite(t *testing.T, milestone string) *Suite {
	t.Helper()
	s := &Suite{t: t, Name: milestone, NS: "samba-e2e-" + strings.ToLower(milestone),
		ctx: context.Background(), start: time.Now()}
	t.Logf("suite %s: namespace %s", milestone, s.NS)
	ns := &corev1.Namespace{}
	if err := env.Client.Get(s.ctx, types.NamespacedName{Name: s.NS}, ns); err != nil {
		t.Fatalf("namespace %s must be created by hack/deploy.sh (WATCH_NAMESPACES): %v", s.NS, err)
	}
	s.clean()
	t.Cleanup(s.teardown)
	s.setupCA()
	return s
}

// clean deletes every SambaDomain (waiting for its finalizer, which needs the operator), then the rest.
func (s *Suite) clean() {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
	defer cancel()
	in := client.InNamespace(s.NS)
	_ = env.Client.DeleteAllOf(ctx, &sambav1.SambaDomainBackup{}, in)
	_ = env.Client.DeleteAllOf(ctx, &sambav1.SambaFileServer{}, in)
	for {
		l := &sambav1.SambaFileServerList{}
		if env.Client.List(ctx, l, in) == nil && len(l.Items) == 0 {
			break
		}
		if ctx.Err() != nil {
			s.t.Errorf("file servers of %s not deleted after 5 min", s.NS)
			return
		}
		time.Sleep(2 * time.Second)
	}
	// Directory resources first, while their domain and its agent still run.
	dirLists := []client.ObjectList{&sambav1.SambaRadiusList{}, &sambav1.SambaGMSAList{}, &sambav1.SambaTrustedCAList{}, &sambav1.SambaGroupPolicyList{}, &sambav1.SambaDNSRecordList{}, &sambav1.SambaGroupList{}, &sambav1.SambaUserList{}, &sambav1.SambaOrganizationalUnitList{}}
	for _, obj := range []client.Object{&sambav1.SambaRadius{}, &sambav1.SambaGMSA{}, &sambav1.SambaTrustedCA{}, &sambav1.SambaGroupPolicy{}, &sambav1.SambaDNSRecord{}, &sambav1.SambaGroup{}, &sambav1.SambaUser{}, &sambav1.SambaOrganizationalUnit{}} {
		_ = env.Client.DeleteAllOf(ctx, obj, in)
	}
	for {
		left := 0
		for _, l := range dirLists {
			if env.Client.List(ctx, l, in) == nil {
				left += meta.LenList(l)
			}
		}
		if left == 0 {
			break
		}
		if ctx.Err() != nil {
			s.t.Errorf("directory resources of %s not deleted after 5 min", s.NS)
			return
		}
		time.Sleep(2 * time.Second)
	}
	_ = env.Client.DeleteAllOf(ctx, &sambav1.SambaDomain{}, in)
	for {
		l := &sambav1.SambaDomainList{}
		if err := env.Client.List(ctx, l, in); err == nil && len(l.Items) == 0 {
			break
		}
		if ctx.Err() != nil {
			s.t.Errorf("SambaDomains of %s not deleted after 5 min", s.NS)
			return
		}
		time.Sleep(2 * time.Second)
	}
	grace := client.GracePeriodSeconds(0)
	for _, obj := range []client.Object{&corev1.Pod{}, &corev1.Service{}, &corev1.PersistentVolumeClaim{}, &corev1.Secret{}} {
		_ = env.Client.DeleteAllOf(ctx, obj, in, grace)
	}
	// Services do not support DeleteCollection.
	svcs := &corev1.ServiceList{}
	if env.Client.List(ctx, svcs, in) == nil {
		for i := range svcs.Items {
			_ = env.Client.Delete(ctx, &svcs.Items[i])
		}
	}
	for _, kind := range []string{"Certificate", "Issuer"} {
		u := &unstructured.Unstructured{}
		u.SetAPIVersion("cert-manager.io/v1")
		u.SetKind(kind)
		_ = env.Client.DeleteAllOf(ctx, u, in)
	}
	for {
		pods := &corev1.PodList{}
		pvcs := &corev1.PersistentVolumeClaimList{}
		if env.Client.List(ctx, pods, in) == nil && env.Client.List(ctx, pvcs, in) == nil && len(pods.Items)+len(pvcs.Items) == 0 {
			return
		}
		if ctx.Err() != nil {
			s.t.Errorf("namespace %s not empty after 5 min", s.NS)
			return
		}
		time.Sleep(2 * time.Second)
	}
}

func (s *Suite) must(err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Affinity restricts e2e pods to the allowed nodes.
func Affinity() *corev1.Affinity {
	return &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
			MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "kubernetes.io/hostname", Operator: corev1.NodeSelectorOpIn, Values: env.Allowed}},
		}}}}}
}

func (s *Suite) apply(objs ...*unstructured.Unstructured) {
	s.t.Helper()
	for _, o := range objs {
		o.SetNamespace(s.NS)
		s.must(env.Client.Create(s.ctx, o))
	}
}

func certManager(kind, name string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "cert-manager.io/v1", "kind": kind,
		"metadata": map[string]any{"name": name}, "spec": spec}}
	return u
}

// setupCA creates a test CA in the suite namespace: self-signed Issuer -> CA Certificate -> CA Issuer "e2e-ca".
// The suite never depends on a CA of the shared cluster.
func (s *Suite) setupCA() {
	s.apply(
		certManager("Issuer", "selfsigned", map[string]any{"selfSigned": map[string]any{}}),
		certManager("Certificate", "e2e-ca", map[string]any{
			"isCA": true, "commonName": "cnds e2e CA " + s.NS, "secretName": "e2e-ca",
			"privateKey": map[string]any{"algorithm": "ECDSA", "size": int64(256)},
			"issuerRef":  map[string]any{"name": "selfsigned", "kind": "Issuer"},
		}),
		certManager("Issuer", "e2e-ca", map[string]any{"ca": map[string]any{"secretName": "e2e-ca"}}),
	)
	sec := &corev1.Secret{}
	s.Eventually("test CA issued", 2*time.Minute, func() error {
		if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "e2e-ca"}, sec); err != nil {
			return err
		}
		if len(sec.Data["tls.crt"]) == 0 {
			return fmt.Errorf("empty CA")
		}
		return nil
	})
	s.caPEM = string(sec.Data["tls.crt"])
}

// Eventually polls fn until it succeeds or the timeout expires (no fixed sleeps, spec §7).
func (s *Suite) Eventually(desc string, timeout time.Duration, fn func() error) time.Duration {
	s.t.Helper()
	start := time.Now()
	var last error
	for {
		if last = fn(); last == nil {
			return time.Since(start)
		}
		if time.Since(start) > timeout {
			s.t.Fatalf("%s: not reached after %s: %v", desc, timeout, last)
		}
		time.Sleep(2 * time.Second)
	}
}

// Consistently checks fn keeps succeeding during d.
func (s *Suite) Consistently(desc string, d time.Duration, fn func() error) {
	s.t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if err := fn(); err != nil {
			s.t.Fatalf("%s: %v", desc, err)
		}
		time.Sleep(3 * time.Second)
	}
}

// Domain returns a SambaDomain spec for this suite, scheduled on allowed nodes, signed by the test CA.
func (s *Suite) Domain(name, realm, netbios string, mut ...func(*sambav1.SambaDomain)) *sambav1.SambaDomain {
	d := &sambav1.SambaDomain{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: s.NS},
		Spec: sambav1.SambaDomainSpec{
			Realm: realm, NetbiosName: netbios,
			TLS:        sambav1.TLSSpec{IssuerRef: sambav1.IssuerRef{Name: "e2e-ca", Kind: "Issuer"}},
			Scheduling: sambav1.SchedulingSpec{Affinity: Affinity()},
		},
	}
	for _, m := range mut {
		m(d)
	}
	return d
}

func (s *Suite) Get(name string) *sambav1.SambaDomain {
	s.t.Helper()
	d := &sambav1.SambaDomain{}
	s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: name}, d))
	return d
}

// WaitReady waits for the Ready condition of a domain and returns the time it took.
func (s *Suite) WaitReady(name string, timeout time.Duration) time.Duration {
	s.t.Helper()
	return s.Eventually("domain "+name+" Ready", timeout, func() error {
		d := &sambav1.SambaDomain{}
		if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: name}, d); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(d.Status.Conditions, sambav1.ConditionReady) {
			c := meta.FindStatusCondition(d.Status.Conditions, sambav1.ConditionReady)
			if c != nil {
				return fmt.Errorf("%s: %s", c.Reason, c.Message)
			}
			return fmt.Errorf("no Ready condition")
		}
		return nil
	})
}

// AdminPassword reads the Administrator password of a domain from its Secret.
func (s *Suite) AdminPassword(d *sambav1.SambaDomain) string {
	s.t.Helper()
	sec := &corev1.Secret{}
	s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: d.Name + "-admin"}, sec))
	return string(sec.Data["password"])
}

// StartToolbox runs the client pod, resolving through the DC like a domain member (docs/dns.md).
func (s *Suite) StartToolbox(nameserver, realm string) {
	s.t.Helper()
	s.toolbox = "toolbox"
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: s.toolbox, Namespace: s.NS},
		Spec: corev1.PodSpec{
			Affinity:  Affinity(),
			DNSPolicy: corev1.DNSNone,
			DNSConfig: &corev1.PodDNSConfig{Nameservers: []string{nameserver}, Searches: []string{strings.ToLower(realm)}},
			Containers: []corev1.Container{{Name: "toolbox", Image: env.Toolbox,
				Command: []string{"sleep", "infinity"}}},
			TerminationGracePeriodSeconds: new(int64),
		},
	}
	s.must(env.Client.Create(s.ctx, pod))
	s.Eventually("toolbox running", 3*time.Minute, func() error {
		p := &corev1.Pod{}
		if err := env.Client.Get(s.ctx, client.ObjectKeyFromObject(pod), p); err != nil {
			return err
		}
		if p.Status.Phase != corev1.PodRunning {
			return fmt.Errorf("phase %s", p.Status.Phase)
		}
		return nil
	})
	// Explicit KDC (the DC address) like a real client points at its DC, so authentication does not
	// depend on SRV auto-registration. dns_lookup_kdc stays on as a fallback.
	krb5 := fmt.Sprintf("[libdefaults]\n default_realm = %s\n dns_lookup_kdc = true\n dns_lookup_realm = false\n rdns = false\n"+
		"[realms]\n %s = {\n  kdc = %s\n  admin_server = %s\n }\n", realm, realm, nameserver, nameserver)
	s.ToolboxStdin(krb5, "sh", "-c", "cat > /etc/krb5.conf")
	s.ToolboxStdin(s.caPEM, "sh", "-c", "cat > /etc/e2e-ca.crt")
}

// Toolbox runs a command in the toolbox and returns stdout+stderr, failing on error.
func (s *Suite) Toolbox(cmd ...string) string {
	s.t.Helper()
	out, err := s.TryToolbox(cmd...)
	if err != nil {
		s.t.Fatalf("toolbox %q: %v\n%s", strings.Join(cmd, " "), err, out)
	}
	return out
}

// TryToolbox runs a command in the toolbox and returns its combined output and error.
func (s *Suite) TryToolbox(cmd ...string) (string, error) {
	return s.tryExec(s.toolbox, "toolbox", nil, cmd...)
}

// ToolboxStdin runs a command with stdin (secrets travel on stdin).
func (s *Suite) ToolboxStdin(stdin string, cmd ...string) string {
	s.t.Helper()
	out, err := s.tryExec(s.toolbox, "toolbox", strings.NewReader(stdin), cmd...)
	if err != nil {
		s.t.Fatalf("toolbox %q: %v\n%s", strings.Join(cmd, " "), err, out)
	}
	return out
}

func (s *Suite) TryToolboxStdin(stdin string, cmd ...string) (string, error) {
	return s.tryExec(s.toolbox, "toolbox", strings.NewReader(stdin), cmd...)
}

// DCExec runs a command in a DC pod.
func (s *Suite) DCExec(pod string, stdin io.Reader, cmd ...string) (string, error) {
	return s.tryExec(pod, dcContainer, stdin, cmd...)
}

func (s *Suite) tryExec(pod, container string, stdin io.Reader, cmd ...string) (string, error) {
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Minute)
	defer cancel()
	out, errOut, err := env.Exec.Exec(ctx, s.NS, pod, container, cmd, stdin)
	return out + errOut, err
}

// Kinit obtains a ticket in the toolbox; the password goes through stdin only.
func (s *Suite) Kinit(principal, password string) error {
	out, err := s.TryToolboxStdin(password+"\n", "kinit", principal)
	if err != nil {
		return fmt.Errorf("kinit %s: %v: %s", principal, err, strings.TrimSpace(out))
	}
	return nil
}

func (s *Suite) Pod(name string) *corev1.Pod {
	s.t.Helper()
	p := &corev1.Pod{}
	s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: name}, p))
	return p
}

func (s *Suite) Exists(obj client.Object, name string) bool {
	err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: name}, obj)
	return !apierrors.IsNotFound(err)
}

// OperatorPod returns the running operator pod.
func OperatorPod(ctx context.Context) (*corev1.Pod, error) {
	l := &corev1.PodList{}
	if err := env.Client.List(ctx, l, client.InNamespace(operatorNamespace), client.MatchingLabels{"control-plane": "controller-manager"}); err != nil {
		return nil, err
	}
	for i := range l.Items {
		if l.Items[i].DeletionTimestamp.IsZero() && l.Items[i].Status.Phase == corev1.PodRunning {
			return &l.Items[i], nil
		}
	}
	return nil, fmt.Errorf("no running operator pod")
}

// teardown dumps diagnostics on failure (spec §7) then deletes the namespace while the operator still runs,
// so that finalizers are processed.
func (s *Suite) teardown() {
	if s.t.Failed() {
		s.dumpArtifacts()
	}
	for i := len(s.cleanups) - 1; i >= 0; i-- {
		s.cleanups[i]()
	}
	if os.Getenv("E2E_KEEP") == "1" {
		s.t.Logf("E2E_KEEP=1: content of namespace %s kept", s.NS)
		return
	}
	s.clean()
}

func (s *Suite) dumpArtifacts() {
	dir := filepath.Join(os.Getenv("E2E_ARTIFACTS"), s.Name+"-"+s.NS)
	_ = os.MkdirAll(dir, 0o755)
	write := func(name, content string) { _ = os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644) }
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	logs := func(ns, pod, container string) string {
		b, err := env.Clientset.CoreV1().Pods(ns).GetLogs(pod, &corev1.PodLogOptions{Container: container}).DoRaw(ctx)
		if err != nil {
			return err.Error()
		}
		return string(b)
	}
	if op, err := OperatorPod(ctx); err == nil {
		write("operator.log", logs(operatorNamespace, op.Name, "manager"))
	}
	domains := &sambav1.SambaDomainList{}
	if env.Client.List(ctx, domains, client.InNamespace(s.NS)) == nil {
		for _, d := range domains.Items {
			b, _ := yaml.Marshal(d)
			write("sambadomain-"+d.Name+".yaml", string(b))
		}
	}
	pods := &corev1.PodList{}
	if env.Client.List(ctx, pods, client.InNamespace(s.NS)) == nil {
		for _, p := range pods.Items {
			b, _ := yaml.Marshal(p)
			write("pod-"+p.Name+".yaml", string(b))
			for _, c := range p.Spec.Containers {
				write("pod-"+p.Name+"-"+c.Name+".log", logs(s.NS, p.Name, c.Name))
			}
			if p.Labels["cnds.dev/role"] == "dc" {
				out, _ := s.DCExec(p.Name, nil, "testparm", "-s")
				write("testparm-"+p.Name+".txt", out)
				out, _ = s.DCExec(p.Name, nil, "samba-tool", "drs", "showrepl", "--summary")
				write("showrepl-"+p.Name+".txt", out)
			}
		}
	}
	evs := &corev1.EventList{}
	if env.Client.List(ctx, evs, client.InNamespace(s.NS)) == nil {
		var b bytes.Buffer
		for _, e := range evs.Items {
			fmt.Fprintf(&b, "%s %s %s/%s %s: %s\n", e.LastTimestamp.Format(time.RFC3339), e.Type,
				e.InvolvedObject.Kind, e.InvolvedObject.Name, e.Reason, e.Message)
		}
		write("events.txt", b.String())
	}
	s.t.Logf("artifacts in %s", dir)
}

// podLog returns the logs of a container; empty on error (used by leak checks).
func (s *Suite) podLog(ns, pod, container string) string {
	ctx, cancel := context.WithTimeout(s.ctx, time.Minute)
	defer cancel()
	b, err := env.Clientset.CoreV1().Pods(ns).GetLogs(pod, &corev1.PodLogOptions{Container: container}).DoRaw(ctx)
	if err != nil {
		return ""
	}
	return string(b)
}

func (s *Suite) operatorLog() string {
	op, err := OperatorPod(s.ctx)
	if err != nil {
		return ""
	}
	return s.podLog(operatorNamespace, op.Name, "manager")
}

func (s *Suite) events() string {
	evs := &corev1.EventList{}
	if env.Client.List(s.ctx, evs, client.InNamespace(s.NS)) != nil {
		return ""
	}
	var b strings.Builder
	for _, e := range evs.Items {
		b.WriteString(e.Reason + " " + e.Message + "\n")
	}
	return b.String()
}

// secretValue reads a password value from a Secret of the suite namespace (test-side only).
func (s *Suite) secretValue(name string) string {
	s.t.Helper()
	sec := &corev1.Secret{}
	s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: name}, sec))
	return string(sec.Data["password"])
}

// waitReadyObj waits for the Ready condition of a namespaced object with a Conditions field.
func (s *Suite) waitUserReady(name string) {
	s.t.Helper()
	s.Eventually("SambaUser "+name+" Ready", 5*time.Minute, func() error {
		u := &sambav1.SambaUser{}
		if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: name}, u); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(u.Status.Conditions, "Ready") {
			return fmt.Errorf("not ready")
		}
		return nil
	})
}

func (s *Suite) waitGroupReady(name string) {
	s.t.Helper()
	s.Eventually("SambaGroup "+name+" Ready", 5*time.Minute, func() error {
		g := &sambav1.SambaGroup{}
		if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: name}, g); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(g.Status.Conditions, "Ready") {
			return fmt.Errorf("not ready")
		}
		return nil
	})
}
