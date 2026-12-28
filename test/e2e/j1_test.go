//go:build e2e

package e2e

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestJ1 covers milestone J1 — single-DC domain (spec §6, docs/traceability.md).
func TestJ1(t *testing.T) {
	s := NewSuite(t, "J1")
	const realm, netbios = "J1.CNDS.TEST", "J1"
	zone := strings.ToLower(realm)
	base := "DC=j1,DC=cnds,DC=test"

	// Two domains provisioned in parallel: "corp" for most criteria, "del" for reclaimPolicy: Delete.
	created := time.Now()
	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, netbios)))
	s.must(env.Client.Create(s.ctx, s.Domain("del", "DEL.CNDS.TEST", "DEL", func(d *sambav1.SambaDomain) {
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))

	var d *sambav1.SambaDomain
	var address, password string
	t.Run("ready-under-5-minutes", func(t *testing.T) {
		s.WaitReady("corp", 5*time.Minute-time.Since(created))
		t.Logf("Ready after %s", time.Since(created).Round(time.Second))
		d = s.Get("corp")
		if d.Status.DomainSID == "" || len(d.Status.DomainControllers) != 1 || d.Status.DomainControllers[0].Address == "" {
			t.Fatalf("status incomplete: %+v", d.Status)
		}
	})
	if d == nil {
		t.FailNow()
	}
	address = d.Status.DomainControllers[0].Address
	password = s.AdminPassword(d)
	s.StartToolbox(address, realm)

	t.Run("operator-rbac-minimal", func(t *testing.T) { checkOperatorRBAC(t, s) })

	t.Run("placement", func(t *testing.T) {
		pods := &corev1.PodList{}
		s.must(env.Client.List(s.ctx, pods, client.InNamespace(s.NS)))
		for _, p := range pods.Items {
			if p.Spec.NodeName != "" && !slices.Contains(env.Allowed, p.Spec.NodeName) {
				t.Errorf("pod %s runs on forbidden node %s", p.Name, p.Spec.NodeName)
			}
		}
	})

	t.Run("unprivileged-dc", func(t *testing.T) {
		c := s.Pod("corp-dc-0").Spec.Containers[0]
		if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
			t.Fatal("DC is privileged")
		}
		out, err := s.DCExec("corp-dc-0", nil, "grep", "CapEff", "/proc/1/status")
		if err != nil || !strings.Contains(out, "00000000000004eb") {
			t.Fatalf("effective capabilities must be the 7: %v %s", err, out)
		}
	})

	t.Run("srv-records", func(t *testing.T) {
		for _, rr := range []string{"_ldap._tcp." + zone, "_kerberos._udp." + zone} {
			out := s.Toolbox("dig", "+short", rr, "SRV")
			if !strings.Contains(out, "dc-0."+zone+".") {
				t.Errorf("%s SRV = %q", rr, out)
			}
		}
		if a := strings.TrimSpace(s.Toolbox("dig", "+short", "dc-0."+zone, "A")); a != address {
			t.Errorf("A dc-0 = %q, want the Service address %s", a, address)
		}
	})

	t.Run("no-pod-ip-in-zone", func(t *testing.T) {
		podIP := s.Pod("corp-dc-0").Status.PodIP
		for _, name := range []string{zone, "dc-0." + zone, "gc._msdcs." + zone, "DomainDnsZones." + zone, "ForestDnsZones." + zone} {
			if out := s.Toolbox("dig", "+short", name, "A"); strings.Contains(out, podIP) {
				t.Errorf("%s resolves to the pod IP %s", name, podIP)
			}
		}
	})

	t.Run("kinit-administrator", func(t *testing.T) {
		if err := s.Kinit("Administrator@"+realm, password); err != nil {
			t.Fatal(err)
		}
		if out := s.Toolbox("klist"); !strings.Contains(out, "krbtgt/"+realm+"@"+realm) {
			t.Fatalf("no TGT: %s", out)
		}
		// Negative: a wrong password is refused by the KDC, not by a network error.
		out, err := s.TryToolboxStdin("wrong-"+password+"\n", "kinit", "Administrator@"+realm)
		if err == nil || !strings.Contains(out, "Password incorrect") && !strings.Contains(out, "Preauthentication failed") {
			t.Fatalf("wrong password must be refused by the KDC: %v %s", err, out)
		}
		s.must(s.Kinit("Administrator@"+realm, password))
	})

	t.Run("ldaps-validated", func(t *testing.T) {
		// Hardened refuses simple binds (they go through NTLM): LDAPS with Kerberos,
		// TLS channel bindings and no SASL security layer on top of TLS.
		s.must(s.Kinit("Administrator@"+realm, password))
		ldaps := func(caFile, cbinding string) (string, error) {
			return s.TryToolbox("env", "LDAPTLS_REQCERT=demand", "LDAPTLS_CACERT="+caFile, "LDAPSASL_CBINDING="+cbinding,
				"ldapsearch", "-LLL", "-Q", "-O", "maxssf=0", "-Y", "GSSAPI", "-H", "ldaps://dc-0."+zone,
				"-b", base, "-s", "base", "objectSid")
		}
		out, err := ldaps("/etc/e2e-ca.crt", "tls-endpoint")
		if err != nil || !strings.Contains(out, "objectSid") {
			t.Fatalf("LDAPS with the test CA: %v\n%s", err, out)
		}
		// Negative: with the system trust store only, the certificate must be rejected.
		out, err = ldaps("/etc/pki/tls/certs/ca-bundle.crt", "tls-endpoint")
		if err == nil || !strings.Contains(out, "Can't contact LDAP server") {
			t.Fatalf("certificate must not validate without the test CA: %v\n%s", err, out)
		}
		// Negative: Hardened requires TLS channel bindings (SEC_E_BAD_BINDINGS, data 35b).
		out, err = ldaps("/etc/e2e-ca.crt", "none")
		if err == nil || !strings.Contains(out, "data 35b") {
			t.Fatalf("SASL without channel bindings must be refused: %v\n%s", err, out)
		}
	})

	t.Run("smbclient-kerberos", func(t *testing.T) {
		out := s.Toolbox("smbclient", "-L", "dc-0."+zone, "--use-kerberos=required")
		for _, share := range []string{"sysvol", "netlogon"} {
			if !regexp.MustCompile(`(?m)^\s+` + share + `\s+Disk`).MatchString(out) {
				t.Errorf("share %s not listed:\n%s", share, out)
			}
		}
	})

	t.Run("pod-deletion-keeps-domain", func(t *testing.T) {
		user := "e2e-persist-" + randHex(2)
		if out, err := s.DCExec("corp-dc-0", nil, "samba-tool", "user", "add", user, "--random-password"); err != nil {
			t.Fatalf("create user: %v %s", err, out)
		}
		sid := s.Get("corp").Status.DomainSID
		old := s.Pod("corp-dc-0")
		s.must(env.Client.Delete(s.ctx, old))
		s.Eventually("new DC pod", 3*time.Minute, func() error {
			p := &corev1.Pod{}
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp-dc-0"}, p); err != nil {
				return err
			}
			if p.UID == old.UID {
				return fmt.Errorf("old pod still there")
			}
			return nil
		})
		s.WaitReady("corp", 5*time.Minute)
		// The restarted pod carries neither the bootstrap order nor the administrator password.
		for _, e := range s.Pod("corp-dc-0").Spec.Containers[0].Env {
			if e.Name == "CNDS_BOOTSTRAP" {
				t.Fatal("restarted DC pod still carries the bootstrap order")
			}
		}
		for _, v := range s.Pod("corp-dc-0").Spec.Volumes {
			if v.Secret != nil && v.Secret.SecretName == "corp-admin" {
				t.Fatal("restarted DC pod still mounts the administrator password")
			}
		}
		if got := s.Get("corp").Status.DomainSID; got != sid {
			t.Fatalf("domain SID changed: %s -> %s", sid, got)
		}
		// The SID really comes from the directory, not only from the status.
		s.must(s.Kinit("Administrator@"+realm, password))
		var out string
		s.Eventually("LDAP after restart", 2*time.Minute, func() error {
			var err error
			out, err = s.TryToolbox("ldapsearch", "-LLL", "-Q", "-Y", "GSSAPI", "-H", "ldap://dc-0."+zone, "-b", base,
				"(sAMAccountName="+user+")", "sAMAccountName")
			if err != nil || !strings.Contains(out, "sAMAccountName: "+user) {
				return fmt.Errorf("%v %s", err, out)
			}
			return nil
		})
		ev := &corev1.EventList{}
		s.must(env.Client.List(s.ctx, ev, client.InNamespace(s.NS)))
		n := 0
		for _, e := range ev.Items {
			if e.InvolvedObject.Name == "corp" && e.Reason == "Provisioned" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("domain must be provisioned exactly once, Provisioned events: %d", n)
		}
	})

	t.Run("operator-restart-no-effect", func(t *testing.T) {
		s.must(s.Kinit("Administrator@"+realm, password))
		usn := func() string {
			out := s.Toolbox("ldapsearch", "-LLL", "-Q", "-Y", "GSSAPI", "-H", "ldap://dc-0."+zone, "-s", "base", "-b", "", "highestCommittedUSN")
			m := regexp.MustCompile(`highestCommittedUSN: (\d+)`).FindStringSubmatch(out)
			if m == nil {
				t.Fatalf("no highestCommittedUSN: %s", out)
			}
			return m[1]
		}
		dc := s.Pod("corp-dc-0")
		restarts := dc.Status.ContainerStatuses[0].RestartCount
		usnBefore := usn()
		op, err := OperatorPod(s.ctx)
		s.must(err)
		s.must(env.Client.Delete(s.ctx, op))
		s.Eventually("new operator pod", 3*time.Minute, func() error {
			p, err := OperatorPod(s.ctx)
			if err != nil {
				return err
			}
			if p.UID == op.UID {
				return fmt.Errorf("old operator still running")
			}
			for _, c := range p.Status.Conditions {
				if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
					return nil
				}
			}
			return fmt.Errorf("new operator not ready")
		})
		// The restarted operator reconciles every domain; nothing may change during this window.
		s.Consistently("DC untouched after operator restart", 60*time.Second, func() error {
			p := s.Pod("corp-dc-0")
			if p.UID != dc.UID || p.Status.ContainerStatuses[0].RestartCount != restarts {
				return fmt.Errorf("DC pod restarted")
			}
			return nil
		})
		if after := usn(); after != usnBefore {
			t.Fatalf("directory written after operator restart: highestCommittedUSN %s -> %s", usnBefore, after)
		}
	})

	t.Run("realm-immutable", func(t *testing.T) {
		cur := s.Get("corp")
		cur.Spec.Realm = "OTHER.CNDS.TEST"
		err := env.Client.Update(s.ctx, cur)
		if err == nil || !strings.Contains(err.Error(), "realm is immutable") {
			t.Fatalf("want admission error 'realm is immutable', got %v", err)
		}
	})

	t.Run("delete-reclaim-retain", func(t *testing.T) {
		s.must(env.Client.Delete(s.ctx, s.Get("corp")))
		s.Eventually("corp deleted", 3*time.Minute, func() error {
			if s.Exists(&sambav1.SambaDomain{}, "corp") {
				return fmt.Errorf("SambaDomain still present")
			}
			for _, n := range []string{"corp-dc-0"} {
				if s.Exists(&corev1.Pod{}, n) {
					return fmt.Errorf("pod %s still present", n)
				}
			}
			for _, n := range []string{"corp-dc-0", "corp"} {
				if s.Exists(&corev1.Service{}, n) {
					return fmt.Errorf("service %s still present", n)
				}
			}
			return nil
		})
		pvc := &corev1.PersistentVolumeClaim{}
		if !s.Exists(pvc, "corp-dc-0") || !pvc.DeletionTimestamp.IsZero() {
			t.Fatal("Retain must keep the volume")
		}
	})

	t.Run("delete-reclaim-delete", func(t *testing.T) {
		s.WaitReady("del", 5*time.Minute)
		s.must(env.Client.Delete(s.ctx, s.Get("del")))
		s.Eventually("del and its volume deleted", 3*time.Minute, func() error {
			for name, obj := range map[string]client.Object{"del": &sambav1.SambaDomain{}} {
				if s.Exists(obj, name) {
					return fmt.Errorf("%s still present", name)
				}
			}
			if s.Exists(&corev1.Pod{}, "del-dc-0") || s.Exists(&corev1.Service{}, "del-dc-0") {
				return fmt.Errorf("pod or service still present")
			}
			if s.Exists(&corev1.PersistentVolumeClaim{}, "del-dc-0") {
				return fmt.Errorf("volume still present")
			}
			return nil
		})
	})
}
