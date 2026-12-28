//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestGPO covers SambaGroupPolicy server-side: the GPO is built, its Registry.pol written, and it is
// linked to an OU. Real application is verified on a joined Windows VM separately.
func TestGPO(t *testing.T) {
	s := NewSuite(t, "GPO")
	const realm = "GPO.CNDS.TEST"
	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, "GPO", func(d *sambav1.SambaDomain) {
		d.Spec.Management = sambav1.ManagementManaged
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))
	s.WaitReady("corp", 5*time.Minute)

	ou := &sambav1.SambaOrganizationalUnit{ObjectMeta: metav1.ObjectMeta{Name: "workstations", Namespace: s.NS},
		Spec: sambav1.SambaOrganizationalUnitSpec{DomainRef: sambav1.LocalRef{Name: "corp"}, Name: "workstations"}}
	s.must(env.Client.Create(s.ctx, ou))
	s.Eventually("OU ready", 2*time.Minute, func() error {
		if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "workstations"}, ou); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(ou.Status.Conditions, "Ready") {
			return fmt.Errorf("not ready")
		}
		return nil
	})

	policyJSON := `[{"keyname":"Software\\Policies\\Samba\\test","valuename":"Hello","class":"MACHINE","type":"REG_SZ","data":"world"},` +
		`{"keyname":"Software\\Policies\\Samba\\test","valuename":"Answer","class":"MACHINE","type":"REG_DWORD","data":42}]`
	s.must(env.Client.Create(s.ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "baseline-pol", Namespace: s.NS},
		Data: map[string]string{"policy.json": policyJSON}}))

	gp := &sambav1.SambaGroupPolicy{ObjectMeta: metav1.ObjectMeta{Name: "baseline", Namespace: s.NS},
		Spec: sambav1.SambaGroupPolicySpec{
			DomainRef:   sambav1.LocalRef{Name: "corp"},
			DisplayName: "cnds baseline",
			Registry:    &sambav1.RegistrySource{ConfigMapRef: corev1.LocalObjectReference{Name: "baseline-pol"}},
			Links:       []sambav1.GPOLink{{OURef: &sambav1.LocalRef{Name: "workstations"}}},
		}}
	s.must(env.Client.Create(s.ctx, gp))

	t.Run("gpo-created-and-linked", func(t *testing.T) {
		s.Eventually("GPO Ready", 2*time.Minute, func() error {
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "baseline"}, gp); err != nil {
				return err
			}
			if !meta.IsStatusConditionTrue(gp.Status.Conditions, "Ready") {
				c := meta.FindStatusCondition(gp.Status.Conditions, "Ready")
				if c != nil {
					return fmt.Errorf("%s: %s", c.Reason, c.Message)
				}
				return fmt.Errorf("no Ready condition")
			}
			return nil
		})
		guid := gp.Status.GUID
		if guid == "" {
			t.Fatal("no GUID")
		}
		// samba-tool sees the GPO with its display name.
		out, err := s.DCExec("corp-dc-0", nil, "samba-tool", "gpo", "listall", "-H", "/var/lib/samba/private/sam.ldb")
		if err != nil || !strings.Contains(out, "cnds baseline") || !strings.Contains(out, guid) {
			t.Fatalf("gpo listall: %v\n%s", err, out)
		}
		// Registry.pol exists and is a PReg file.
		pol := "/var/lib/samba/sysvol/gpo.cnds.test/Policies/" + guid + "/Machine/Registry.pol"
		head, err := s.DCExec("corp-dc-0", nil, "sh", "-c", "head -c4 "+pol)
		if err != nil || !strings.HasPrefix(head, "PReg") {
			t.Fatalf("Registry.pol not a PReg file: %v %q", err, head)
		}
		// The OU carries a gPLink to this GPO.
		link, err := s.DCExec("corp-dc-0", nil, "ldbsearch", "-H", "/var/lib/samba/private/sam.ldb",
			"-b", ou.Status.DN, "-s", "base", "gPLink")
		if err != nil || !strings.Contains(link, guid) {
			t.Fatalf("gPLink not set on OU: %v\n%s", err, link)
		}
	})

	t.Run("content-change-bumps-version", func(t *testing.T) {
		v0 := gp.Status.Version
		cm := &corev1.ConfigMap{}
		s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "baseline-pol"}, cm))
		cm.Data["policy.json"] = `[{"keyname":"Software\\Policies\\Samba\\test","valuename":"Hello","class":"MACHINE","type":"REG_SZ","data":"changed"}]`
		s.must(env.Client.Update(s.ctx, cm))
		s.Eventually("version bumped", 2*time.Minute, func() error {
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "baseline"}, gp); err != nil {
				return err
			}
			if gp.Status.Version <= v0 {
				return fmt.Errorf("version still %d", gp.Status.Version)
			}
			return nil
		})
	})

	t.Run("deletion-removes-gpo", func(t *testing.T) {
		guid := gp.Status.GUID
		s.must(env.Client.Delete(s.ctx, gp))
		s.Eventually("GPO gone", 2*time.Minute, func() error {
			if s.Exists(&sambav1.SambaGroupPolicy{}, "baseline") {
				return fmt.Errorf("resource present")
			}
			out, _ := s.DCExec("corp-dc-0", nil, "samba-tool", "gpo", "listall", "-H", "/var/lib/samba/private/sam.ldb")
			if strings.Contains(out, guid) {
				return fmt.Errorf("GPO still in directory")
			}
			return nil
		})
	})
}
