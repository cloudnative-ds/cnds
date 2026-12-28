package resources

import (
	"strings"
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func celCE(withProvision bool) *sambav1.SambaCertEnrollment {
	ce := &sambav1.SambaCertEnrollment{}
	ce.Name, ce.Namespace = "enroll", "ns"
	ce.Spec.OpenBao = sambav1.OpenBaoRef{
		Address:        "http://bao:8200",
		Mount:          "pki-x",
		TokenSecretRef: sambav1.SecretKeyRef{Name: "sign-tok", Key: "token"},
	}
	ce.Spec.Templates = []sambav1.CertTemplate{{Name: "Machine", Role: "server"}}
	if withProvision {
		ce.Spec.OpenBao.ProvisionTokenSecretRef = &sambav1.SecretKeyRef{Name: "prov-tok", Key: "token"}
	}
	return ce
}

func TestCEDeploymentCELRoleInitContainer(t *testing.T) {
	d := CEDeployment(celCE(true), "img:1", "enroll.example.test", "", "")
	ics := d.Spec.Template.Spec.InitContainers
	if len(ics) != 1 || ics[0].Name != "ensure-cel-roles" {
		t.Fatalf("want one init container 'ensure-cel-roles', got %+v", ics)
	}
	args := strings.Join(ics[0].Args, " ")
	for _, want := range []string{"--ensure-cel-roles", "--bao-mount=pki-x", "--bao-token-file=/provbao/token", "--templates=Machine=server"} {
		if !strings.Contains(args, want) {
			t.Errorf("init container args missing %q; got %q", want, args)
		}
	}
	// The init container must NOT serve traffic and must read the provision token, not the sign token.
	if len(ics[0].VolumeMounts) != 1 || ics[0].VolumeMounts[0].MountPath != "/provbao" {
		t.Errorf("init container must mount only the provision token at /provbao, got %+v", ics[0].VolumeMounts)
	}
	// The runtime container stays sign-only (cel/sign) and must not get the provision token.
	rt := d.Spec.Template.Spec.Containers[0]
	rtArgs := strings.Join(rt.Args, " ")
	if !strings.Contains(rtArgs, "--sign-path=cel/sign") {
		t.Errorf("runtime container must use --sign-path=cel/sign; got %q", rtArgs)
	}
	for _, m := range rt.VolumeMounts {
		if m.MountPath == "/provbao" {
			t.Error("runtime container must NOT mount the provision token")
		}
	}
}

// When the co-located domain enables PKINIT on the same mount (kdcRole set), the provisioning init ensures
// the KDC CEL role too — but the runtime must stay free of it (its sign-only token must not carry
// cel/sign/kdc; a KDC-signing capability is a KDC-impersonation primitive).
func TestCEDeploymentKDCRoleInitOnly(t *testing.T) {
	d := CEDeployment(celCE(true), "img:1", "enroll.example.test", "kdc", "logon")
	initArgs := strings.Join(d.Spec.Template.Spec.InitContainers[0].Args, " ")
	if !strings.Contains(initArgs, "kdc=kdc:kdc:logon") {
		t.Errorf("init --templates must ensure the kdc role (kdc=kdc:kdc:logon); got %q", initArgs)
	}
	rtArgs := strings.Join(d.Spec.Template.Spec.Containers[0].Args, " ")
	if strings.Contains(rtArgs, "kdc") {
		t.Errorf("runtime args must NOT carry the kdc role (hardening); got %q", rtArgs)
	}
}

func TestCEDeploymentNoInitContainerWithoutProvisionToken(t *testing.T) {
	d := CEDeployment(celCE(false), "img:1", "enroll.example.test", "", "")
	if len(d.Spec.Template.Spec.InitContainers) != 0 {
		t.Errorf("no provision token → no init container (CEL roles are admin-managed); got %+v", d.Spec.Template.Spec.InitContainers)
	}
	for _, v := range d.Spec.Template.Spec.Volumes {
		if v.Name == "provbao" {
			t.Error("no provision volume should be mounted without a provision token")
		}
	}
}
