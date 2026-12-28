//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/pkinit"
)

// TestRADIUS covers SambaRadius (V9): one FreeRADIUS server offering EAP-TLS (certificate,
// no join) and EAP-TTLS/PAP (password validated by Kerberos, Hardened-safe, needs a machine keytab the join
// init container drops). No NTLM.
func TestRADIUS(t *testing.T) {
	s := NewSuite(t, "RADIUS")
	const realm = "RAD.CNDS.TEST"
	const pod = "corp-dc-0"
	const alicePw = "Alice!2026pass"
	d := s.Domain("corp", realm, "RAD", func(d *sambav1.SambaDomain) {
		d.Spec.Management = sambav1.ManagementManaged
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})
	s.must(env.Client.Create(s.ctx, d))
	s.WaitReady("corp", 5*time.Minute)
	s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "corp"}, d))

	// A user whose password the password method validates.
	if _, err := s.DCExec(pod, nil, "samba-tool", "user", "create", "alice", alicePw, "-H", "/var/lib/samba/private/sam.ldb"); err != nil {
		t.Fatalf("create alice: %v", err)
	}
	// Join credentials (Administrator) and the EAP-TLS client CA + NAS secret.
	s.must(env.Client.Create(s.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "radius-join", Namespace: s.NS},
		Data: map[string][]byte{"username": []byte("Administrator"), "password": []byte(s.AdminPassword(d))}}))
	caCert, caKey, caPEM, err := pkinit.CA("cnds e2e radius client CA", 24*time.Hour)
	s.must(err)
	s.must(env.Client.Create(s.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "radius-client-ca", Namespace: s.NS},
		Data: map[string][]byte{"ca.crt": caPEM}}))
	s.must(env.Client.Create(s.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "nas-secret", Namespace: s.NS},
		Data: map[string][]byte{"secret": []byte("testing123")}}))

	sr := &sambav1.SambaRadius{
		ObjectMeta: metav1.ObjectMeta{Name: "radius", Namespace: s.NS},
		Spec: sambav1.SambaRadiusSpec{
			DomainRef:         sambav1.LocalRef{Name: "corp"},
			Methods:           []string{"eap-tls", "ttls-pap"},
			TLS:               sambav1.TLSSpec{IssuerRef: sambav1.IssuerRef{Name: "e2e-ca", Kind: "Issuer"}},
			ClientCASecretRef: corev1.LocalObjectReference{Name: "radius-client-ca"},
			Join:              &sambav1.RadiusJoin{SecretRef: corev1.LocalObjectReference{Name: "radius-join"}, UsernameKey: "username", PasswordKey: "password"},
			Clients:           []sambav1.RadiusClient{{Name: "local", Subnet: "127.0.0.1", SecretRef: corev1.LocalObjectReference{Name: "nas-secret"}}},
			Scheduling:        sambav1.SchedulingSpec{Affinity: Affinity()},
		},
	}
	s.must(env.Client.Create(s.ctx, sr))
	s.Eventually("RADIUS ready", 4*time.Minute, func() error {
		if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "radius"}, sr); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(sr.Status.Conditions, "Ready") {
			if c := meta.FindStatusCondition(sr.Status.Conditions, "Ready"); c != nil {
				return fmt.Errorf("%s: %s", c.Reason, c.Message)
			}
			return fmt.Errorf("not ready")
		}
		return nil
	})

	writeFiles := func(rpod string, files map[string][]byte) error {
		for name, data := range files {
			if _, _, err := env.Exec.Exec(s.ctx, s.NS, rpod, "radius", []string{"sh", "-c", "cat > /run/" + name}, bytes.NewReader(data)); err != nil {
				return fmt.Errorf("write %s: %w", name, err)
			}
		}
		return nil
	}

	t.Run("eap-tls-access-accept", func(t *testing.T) {
		userCrt, userKey, err := pkinit.ClientCert(caCert, caKey, "alice@"+realm, 24*time.Hour)
		s.must(err)
		eapol := "network={\n\tkey_mgmt=IEEE8021X\n\teap=TLS\n\tidentity=\"alice\"\n\tca_cert=\"/run/server-ca.pem\"\n\tclient_cert=\"/run/u.crt\"\n\tprivate_key=\"/run/u.key\"\n}\n"
		s.Eventually("EAP-TLS Access-Accept", 2*time.Minute, func() error {
			rpod := s.radiusPod()
			if rpod == "" {
				return fmt.Errorf("no radius pod")
			}
			if err := writeFiles(rpod, map[string][]byte{"server-ca.pem": []byte(s.caPEM), "u.crt": userCrt, "u.key": userKey, "tls.conf": []byte(eapol)}); err != nil {
				return err
			}
			out, _, _ := env.Exec.Exec(s.ctx, s.NS, rpod, "radius",
				[]string{"eapol_test", "-c", "/run/tls.conf", "-a", "127.0.0.1", "-p", "1812", "-s", "testing123"}, nil)
			if !strings.Contains(out, "SUCCESS") || !strings.Contains(out, "Access-Accept") {
				return fmt.Errorf("not accepted: %s", lastLinesStr(out, 4))
			}
			return nil
		})
	})

	t.Run("ttls-pap-password-via-kerberos", func(t *testing.T) {
		conf := func(pw string) []byte {
			return []byte("network={\n\tkey_mgmt=IEEE8021X\n\teap=TTLS\n\tanonymous_identity=\"anon\"\n\tidentity=\"alice\"\n\tpassword=\"" + pw + "\"\n\tphase2=\"auth=PAP\"\n\tca_cert=\"/run/server-ca.pem\"\n}\n")
		}
		s.Eventually("TTLS-PAP Access-Accept", 3*time.Minute, func() error {
			rpod := s.radiusPod()
			if rpod == "" {
				return fmt.Errorf("no radius pod")
			}
			if err := writeFiles(rpod, map[string][]byte{"server-ca.pem": []byte(s.caPEM), "ok.conf": conf(alicePw)}); err != nil {
				return err
			}
			out, _, _ := env.Exec.Exec(s.ctx, s.NS, rpod, "radius",
				[]string{"eapol_test", "-c", "/run/ok.conf", "-a", "127.0.0.1", "-p", "1812", "-s", "testing123"}, nil)
			if !strings.Contains(out, "SUCCESS") || !strings.Contains(out, "Access-Accept") {
				return fmt.Errorf("good password not accepted: %s", lastLinesStr(out, 5))
			}
			return nil
		})
		// A wrong password must be rejected.
		rpod := s.radiusPod()
		s.must(writeFiles(rpod, map[string][]byte{"bad.conf": conf("WRONGpass9")}))
		out, _, _ := env.Exec.Exec(s.ctx, s.NS, rpod, "radius",
			[]string{"eapol_test", "-c", "/run/bad.conf", "-a", "127.0.0.1", "-p", "1812", "-s", "testing123"}, nil)
		if strings.Contains(out, "Access-Accept") {
			t.Fatalf("wrong password was accepted: %s", lastLinesStr(out, 4))
		}
	})
}

func (s *Suite) radiusPod() string {
	l := &corev1.PodList{}
	if err := env.Client.List(context.Background(), l, client.InNamespace(s.NS),
		client.MatchingLabels{"app.kubernetes.io/instance": "radius"}); err != nil {
		return ""
	}
	for _, p := range l.Items {
		if p.Status.Phase == corev1.PodRunning {
			return p.Name
		}
	}
	return ""
}

func lastLinesStr(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
