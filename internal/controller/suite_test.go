package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/agent"
)

var (
	testScheme = runtime.NewScheme()
	k8s        client.Client
)

// TestMain starts a real API server (envtest) with our CRD and a minimal cert-manager CRD.
// No Samba: the DC lifecycle is a fake.
func TestMain(m *testing.M) {
	_ = clientgoscheme.AddToScheme(testScheme)
	_ = sambav1.AddToScheme(testScheme)
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases"), filepath.Join("testdata", "crds")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "envtest:", err)
		os.Exit(1)
	}
	k8s, err = client.New(cfg, client.Options{Scheme: testScheme})
	if err != nil {
		fmt.Fprintln(os.Stderr, "client:", err)
		os.Exit(1)
	}
	code := m.Run()
	_ = env.Stop()
	os.Exit(code)
}

// fakeAgent simulates the agent of the DC pod: it provisions only when the pod carries the bootstrap
// order and the (simulated) volume is empty, like internal/agent.Decide.
type fakeAgent struct {
	mu         sync.Mutex
	sid        string // marker on the volume, "" = empty volume
	provisions int
	calls      int
}

func (f *fakeAgent) Status(ctx context.Context, pod *corev1.Pod) (agent.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	order := false
	for _, e := range pod.Spec.Containers[0].Env {
		if e.Name == agent.BootstrapEnv && e.Value == "provision" {
			order = true
		}
	}
	if f.sid != "" {
		return agent.Status{Phase: agent.PhaseRunning, Provisioned: true, DomainSID: f.sid, SambaRunning: true}, nil
	}
	if !order {
		return agent.Status{Phase: agent.PhaseWaitingForBootstrap}, nil
	}
	// The bootstrap Secret volume is optional: a missing Secret is reported by the agent.
	for _, v := range pod.Spec.Volumes {
		if v.Name == "bootstrap" {
			sec := &corev1.Secret{}
			if err := k8s.Get(ctx, types.NamespacedName{Namespace: pod.Namespace, Name: v.Secret.SecretName}, sec); err != nil {
				return agent.Status{Phase: agent.PhaseFailed, Reason: "AdminSecretMissing", Error: "bootstrap password not mounted"}, nil
			}
		}
	}
	f.provisions++
	f.sid = "S-1-5-21-1111-2222-3333"
	return agent.Status{Phase: agent.PhaseStarting, Provisioned: true, DomainSID: f.sid, ProvisionedBy: "this-pod"}, nil
}

func newReconciler(a agent.Client) *SambaDomainReconciler {
	return &SambaDomainReconciler{
		Client: k8s, Scheme: testScheme, Agent: a, Recorder: newFakeEventRecorder(100),
		DefaultImage: "registry.example/dc@sha256:0", AgentImage: "registry.example/operator@sha256:1", ClusterDNS: "10.43.0.10",
	}
}
