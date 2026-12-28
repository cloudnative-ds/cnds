package resources

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func domain() *sambav1.SambaDomain {
	return &sambav1.SambaDomain{
		Name: "corp", Namespace: "ad",
		Spec: sambav1.SambaDomainSpec{
			Realm: "CORP.EXAMPLE.ORG", NetbiosName: "CORP",
			TLS: sambav1.TLSSpec{IssuerRef: sambav1.IssuerRef{Name: "ca"}},
		},
	}
}

func TestNames(t *testing.T) {
	d := domain()
	if DCName(d, PrimaryDC(d)) != "corp-dc-0" || DCFQDN(d, PrimaryDC(d)) != "dc-0.corp.example.org" || AdminSecretName(d) != "corp-admin" {
		t.Fatal("unexpected names")
	}
	d.Spec.AdminPasswordSecretRef = &sambav1.SecretKeyRef{Name: "mine", Key: "pw"}
	if AdminSecretName(d) != "mine" || AdminSecretKey(d) != "pw" {
		t.Fatal("user secret ignored")
	}
}

func TestDCServiceLoadBalancerDefaultAndUserMetadata(t *testing.T) {
	d := domain()
	d.Spec.Network.DCService.Annotations = map[string]string{"metallb.io/address-pool": "ad"}
	d.Spec.Network.DCServiceOverrides = []sambav1.DCServiceOverride{
		{Ordinal: 0, Annotations: map[string]string{"metallb.io/loadBalancerIPs": "192.168.0.210"}},
		{Ordinal: 1, Annotations: map[string]string{"metallb.io/loadBalancerIPs": "192.168.0.211"}},
	}
	d.Spec.Network.DCService.Labels = map[string]string{LabelDC: "hijack", "pool": "ad"}
	svc := &corev1.Service{}
	MutateDCService(d, PrimaryDC(d), svc)
	if svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
		t.Fatalf("type = %s", svc.Spec.Type)
	}
	if svc.Annotations["metallb.io/loadBalancerIPs"] != "192.168.0.210" || svc.Annotations["metallb.io/address-pool"] != "ad" {
		t.Fatalf("annotations = %v", svc.Annotations)
	}
	if svc.Labels[LabelDC] != "corp-dc-0" || svc.Labels["pool"] != "ad" {
		t.Fatalf("operator labels must win, user labels kept: %v", svc.Labels)
	}
	if !svc.Spec.PublishNotReadyAddresses {
		t.Fatal("DC Service must publish not-ready addresses")
	}
}

func TestDCServiceKeepsNodePortsAndForeignMetadata(t *testing.T) {
	d := domain()
	svc := &corev1.Service{}
	MutateDCService(d, PrimaryDC(d), svc)
	for i := range svc.Spec.Ports {
		svc.Spec.Ports[i].NodePort = 30000 + int32(i)
	}
	svc.Annotations = map[string]string{"other-controller/x": "y"}
	before := svc.DeepCopy()
	MutateDCService(d, PrimaryDC(d), svc)
	if !slices.EqualFunc(before.Spec.Ports, svc.Spec.Ports, func(a, b corev1.ServicePort) bool { return a == b }) {
		t.Fatal("node ports must be preserved, otherwise every reconcile updates the Service")
	}
	if svc.Annotations["other-controller/x"] != "y" {
		t.Fatal("foreign annotations must be kept")
	}
}

func TestDomainDNSService(t *testing.T) {
	d := domain()
	svc := &corev1.Service{}
	MutateDomainDNSService(d, svc)
	// ClusterIP by default — for in-cluster consumers (pods, VMs).
	if svc.Spec.Type != corev1.ServiceTypeClusterIP {
		t.Fatalf("default type = %s, want ClusterIP", svc.Spec.Type)
	}
	if svc.Spec.Selector[LabelDomain] != d.Name || svc.Spec.Selector[LabelRole] != "dc" {
		t.Fatalf("selector must target all DCs of the domain: %v", svc.Spec.Selector)
	}
	if svc.Spec.PublishNotReadyAddresses {
		t.Fatal("DNS Service must serve ready DCs only, so a down DC drops out of the VIP")
	}
	ports := map[string]corev1.Protocol{}
	for _, p := range svc.Spec.Ports {
		ports[p.Name] = p.Protocol
	}
	if len(svc.Spec.Ports) != 2 || ports["dns-udp"] != corev1.ProtocolUDP || ports["dns-tcp"] != corev1.ProtocolTCP {
		t.Fatalf("DNS Service must expose exactly DNS 53 udp+tcp: %v", svc.Spec.Ports)
	}

	// Opt-in LoadBalancer with L2/pool annotations.
	d.Spec.Network.DNSService.Type = corev1.ServiceTypeLoadBalancer
	d.Spec.Network.DNSService.Annotations = map[string]string{"metallb.io/address-pool": "ad"}
	svc2 := &corev1.Service{}
	MutateDomainDNSService(d, svc2)
	if svc2.Spec.Type != corev1.ServiceTypeLoadBalancer {
		t.Fatalf("type = %s, want LoadBalancer when enabled", svc2.Spec.Type)
	}
	if svc2.Annotations["metallb.io/address-pool"] != "ad" {
		t.Fatalf("L2 annotations must be applied to the DNS Service: %v", svc2.Annotations)
	}
}

func TestDomainNTPService(t *testing.T) {
	d := domain()
	svc := &corev1.Service{}
	MutateDomainNTPService(d, svc)
	if svc.Spec.Type != corev1.ServiceTypeClusterIP {
		t.Fatalf("default type = %s, want ClusterIP", svc.Spec.Type)
	}
	if svc.Spec.Selector[LabelDomain] != d.Name || svc.Spec.Selector[LabelRole] != "dc" {
		t.Fatalf("selector must target all DCs of the domain: %v", svc.Spec.Selector)
	}
	if svc.Spec.PublishNotReadyAddresses {
		t.Fatal("NTP Service must serve ready DCs only, so a down DC drops out of the VIP")
	}
	if len(svc.Spec.Ports) != 1 || svc.Spec.Ports[0].Name != "ntp" || svc.Spec.Ports[0].Port != 123 || svc.Spec.Ports[0].Protocol != corev1.ProtocolUDP {
		t.Fatalf("NTP Service must expose exactly ntp 123 udp: %v", svc.Spec.Ports)
	}

	// Opt-in LoadBalancer with L2/pool annotations.
	d.Spec.Network.NTPService.Type = corev1.ServiceTypeLoadBalancer
	d.Spec.Network.NTPService.Annotations = map[string]string{"metallb.io/address-pool": "ad"}
	svc2 := &corev1.Service{}
	MutateDomainNTPService(d, svc2)
	if svc2.Spec.Type != corev1.ServiceTypeLoadBalancer {
		t.Fatalf("type = %s, want LoadBalancer when enabled", svc2.Spec.Type)
	}
	if svc2.Annotations["metallb.io/address-pool"] != "ad" {
		t.Fatalf("L2 annotations must be applied to the NTP Service: %v", svc2.Annotations)
	}
}

func TestPortsIncludeFixedDRSUAPIAndRange(t *testing.T) {
	names := make([]string, 0, len(DCPorts()))
	for _, p := range DCPorts() {
		names = append(names, p.Name)
	}
	for _, want := range []string{"drsuapi", "rpc-49153", "rpc-49167", "ldaps", "kerberos-udp", "dns-tcp"} {
		if !slices.Contains(names, want) {
			t.Errorf("missing port %s", want)
		}
	}
	if slices.Contains(names, "rpc-49152") || slices.Contains(names, "rpc-49168") {
		t.Fatal("dynamic range must be 49153-49167")
	}
}

func TestServiceAddress(t *testing.T) {
	d := domain()
	svc := &corev1.Service{Spec: corev1.ServiceSpec{ClusterIP: "10.43.0.5"}}
	if ServiceAddress(d, svc) != "" {
		t.Fatal("LoadBalancer without ingress has no address yet")
	}
	svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{IP: "192.168.0.210"}}
	if ServiceAddress(d, svc) != "192.168.0.210" {
		t.Fatal("LoadBalancer address")
	}
	d.Spec.Network.DCAddressing = sambav1.AddressingClusterIP
	if ServiceAddress(d, svc) != "10.43.0.5" {
		t.Fatal("ClusterIP address")
	}
}

func TestPodIsUnprivilegedAndHashIsStable(t *testing.T) {
	d := domain()
	in := PodInputs{Image: "img@sha256:1", ClusterDNS: "10.43.0.10", SmbConf: "x", TLSRevision: "1"}
	p := Pod(d, PrimaryDC(d), in)
	c := p.Spec.Containers[0]
	if c.SecurityContext.Privileged != nil || slices.Contains(c.SecurityContext.Capabilities.Add, "SYS_ADMIN") {
		t.Fatal("DC must not be privileged")
	}
	if !slices.Contains(c.SecurityContext.Capabilities.Drop, "ALL") || *c.SecurityContext.AllowPrivilegeEscalation {
		t.Fatal("capabilities must be dropped")
	}
	if p.Spec.Hostname != "dc-0" || p.Spec.DNSConfig.Nameservers[0] != "127.0.0.1" {
		t.Fatal("hostname or DNS")
	}
	if Pod(d, PrimaryDC(d), in).Annotations[AnnotationSpecHash] != p.Annotations[AnnotationSpecHash] {
		t.Fatal("hash must be deterministic")
	}
	in.SmbConf = "y"
	if Pod(d, PrimaryDC(d), in).Annotations[AnnotationSpecHash] == p.Annotations[AnnotationSpecHash] {
		t.Fatal("config change must change the hash")
	}
	in.SmbConf, in.TLSRevision = "x", "2"
	if Pod(d, PrimaryDC(d), in).Annotations[AnnotationSpecHash] == p.Annotations[AnnotationSpecHash] {
		t.Fatal("certificate renewal must change the hash")
	}
	in.TLSRevision = "1"
	in.Bootstrap = true
	b := Pod(d, PrimaryDC(d), in)
	if b.Annotations[AnnotationSpecHash] != p.Annotations[AnnotationSpecHash] {
		t.Fatal("the bootstrap order must not change the hash, or the DC restarts right after provisioning")
	}
	if b.Spec.Volumes[len(b.Spec.Volumes)-1].Secret.SecretName != "corp-admin" || !*b.Spec.Volumes[len(b.Spec.Volumes)-1].Secret.Optional {
		t.Fatal("bootstrap pod mounts the admin Secret, optionally")
	}
	for _, v := range p.Spec.Volumes {
		if v.Secret != nil && v.Secret.SecretName == "corp-admin" {
			t.Fatal("only the bootstrap pod mounts the admin password")
		}
	}
}

func TestPodSchedulingFromSpec(t *testing.T) {
	d := domain()
	d.Spec.Scheduling.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
			MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "kubernetes.io/hostname", Operator: corev1.NodeSelectorOpNotIn, Values: []string{"workload-4"}}},
		}}}}}
	p := Pod(d, PrimaryDC(d), PodInputs{Image: "i"})
	if p.Spec.Affinity == nil || p.Spec.Affinity.NodeAffinity == nil {
		t.Fatal("affinity not applied")
	}
}

// TestPodHashStableAcrossReplicaCount locks the scale-restart fix: the soft anti-affinity is attached to
// every DC of a set unconditionally (a no-op at count 1, no peer matches the selector), so scaling the set
// up or down does NOT change an existing DC's spec hash — which would otherwise needlessly restart the
// running DCs just to add or drop a scheduling-only (IgnoredDuringExecution) term.
func TestPodHashStableAcrossReplicaCount(t *testing.T) {
	in := PodInputs{Image: "img@sha256:1", SmbConf: "x", TLSRevision: "1"}
	d := domain()
	d.Spec.DCs = []sambav1.DCSet{{Name: "dc", Count: 1}}
	one := Pod(d, Instances(d)[0], in)
	if one.Spec.Affinity == nil || one.Spec.Affinity.PodAntiAffinity == nil {
		t.Fatal("a DC of a set must carry the soft anti-affinity even at count 1")
	}
	d.Spec.DCs = []sambav1.DCSet{{Name: "dc", Count: 2}}
	two := Pod(d, Instances(d)[0], in)
	if one.Annotations[AnnotationSpecHash] != two.Annotations[AnnotationSpecHash] {
		t.Fatal("scaling the set must not change DC-0's spec hash (would restart the running DC for nothing)")
	}
}

func TestCertificateSANs(t *testing.T) {
	d := domain()
	c := Certificate(d, PrimaryDC(d), "192.168.0.210")
	spec := c.Object["spec"].(map[string]any)
	dns := spec["dnsNames"].([]any)
	if dns[0] != "dc-0.corp.example.org" || dns[1] != "corp.example.org" {
		t.Fatalf("dnsNames = %v", dns)
	}
	if spec["issuerRef"].(map[string]any)["kind"] != "Issuer" {
		t.Fatal("default issuer kind")
	}
}

func TestCoreDNSStub(t *testing.T) {
	got := CoreDNSStub(domain(), []string{"192.168.0.210"})
	want := "corp.example.org:53 {\n    errors\n    cache 30\n    forward . 192.168.0.210\n}\n"
	if got != want {
		t.Fatalf("got %q", got)
	}
}

// TestPodMultusNetworks checks a DC set's placement.networks become the Multus annotation (secondary
// interfaces), passed through verbatim including "ns/nad" refs, and absent when no networks are set.
func TestPodEnrollerForPKINITCAIssuance(t *testing.T) {
	d := domain()
	in := PodInputs{Image: "dc@sha256:1", AgentImage: "op@sha256:2"}

	// Without caIssuance: no enroller init container.
	for _, c := range Pod(d, PrimaryDC(d), in).Spec.InitContainers {
		if c.Name == "enroll-kdc" {
			t.Fatal("enroll-kdc init container present without spec.pkinit.caIssuance")
		}
	}

	d.Spec.PKINIT = &sambav1.PKINITSpec{
		Enabled: true,
		CAIssuance: &sambav1.PKINITCAIssuance{
			Address: "http://bao.openbao.svc.cluster.local:8200", Mount: "pki-samba-poc", Role: "kdc",
			TokenSecretRef: sambav1.SecretKeyRef{Name: "sign-tok", Key: "token"},
		},
	}
	p := Pod(d, PrimaryDC(d), in)

	var enr *corev1.Container
	for i := range p.Spec.InitContainers {
		if p.Spec.InitContainers[i].Name == "enroll-kdc" {
			enr = &p.Spec.InitContainers[i]
		}
	}
	if enr == nil {
		t.Fatal("enroll-kdc init container missing with spec.pkinit.caIssuance")
	}
	if enr.Image != in.AgentImage {
		t.Errorf("enroller image = %q, want the agent image %q (it runs /ces-server)", enr.Image, in.AgentImage)
	}
	for _, want := range []string{
		"--enroll-kdc", "--bao-mount=pki-samba-poc", "--kdc-role=kdc",
		"--kdc-realm=CORP.EXAMPLE.ORG", "--kdc-cn=dc-0.corp.example.org", "--out-dir=/op/pkinit",
	} {
		if !slices.Contains(enr.Args, want) {
			t.Errorf("enroller args missing %q; got %v", want, enr.Args)
		}
	}
	// The sign token is mounted world-readable (0444): the DC pod has no fsGroup, so a non-root enroller
	// could not read a 0440 root-owned file.
	var mode *int32
	for _, v := range p.Spec.Volumes {
		if v.Name == "pkinit-bao" && v.Secret != nil {
			mode = v.Secret.DefaultMode
		}
	}
	if mode == nil || *mode != 0o444 {
		t.Errorf("pkinit-bao DefaultMode = %v, want 0444", mode)
	}
	// The DC container reads the handoff volume the enroller writes.
	var mainMounts bool
	for _, m := range p.Spec.Containers[0].VolumeMounts {
		if m.Name == "pkinit-cert" {
			mainMounts = true
		}
	}
	if !mainMounts {
		t.Error("DC container does not mount the enrolled-cert handoff (pkinit-cert)")
	}
}

func TestPodMultusNetworks(t *testing.T) {
	d := domain()
	d.Spec.DCs = []sambav1.DCSet{{Name: "dc", Count: 1, Placement: &sambav1.Placement{Networks: []string{"corp-net", "infra/mgmt-net"}}}}
	inst := Instances(d)[0]
	p := Pod(d, inst, PodInputs{Image: "i"})
	if got := p.Annotations[MultusNetworksAnnotation]; got != "corp-net,infra/mgmt-net" {
		t.Fatalf("multus annotation = %q, want %q", got, "corp-net,infra/mgmt-net")
	}
	// No networks => no annotation.
	d2 := domain()
	p2 := Pod(d2, Instances(d2)[0], PodInputs{Image: "i"})
	if _, ok := p2.Annotations[MultusNetworksAnnotation]; ok {
		t.Fatalf("multus annotation set with no networks")
	}
}
