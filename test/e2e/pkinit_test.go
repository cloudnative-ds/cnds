//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/pkinit"
)

// TestPKINIT covers SambaDomain.spec.pkinit (V7b): with PKINIT enabled and a CA published
// via SambaTrustedCA, a certificate issued by that CA logs a user in (kinit -X yields a TGT), entirely on
// Linux. The agent forges the KDC certificate itself; client certificates come from an external CA.
func TestPKINIT(t *testing.T) {
	s := NewSuite(t, "PKINIT")
	const realm = "PKI.CNDS.TEST"
	const base = "DC=pki,DC=cnds,DC=test"
	const pod = "corp-dc-0"
	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, "PKI", func(d *sambav1.SambaDomain) {
		d.Spec.Management = sambav1.ManagementManaged
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
		d.Spec.PKINIT = &sambav1.PKINITSpec{Enabled: true}
	})))
	s.WaitReady("corp", 5*time.Minute)

	// External client CA: its certificate is published into NTAuth; it signs the user certificate.
	caCert, caKey, caPEM, err := pkinit.CA("cnds e2e client CA", 24*time.Hour)
	s.must(err)
	s.must(env.Client.Create(s.ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "client-ca", Namespace: s.NS},
		Data:       map[string][]byte{"ca.crt": caPEM},
	}))
	s.must(env.Client.Create(s.ctx, &sambav1.SambaTrustedCA{
		ObjectMeta: metav1.ObjectMeta{Name: "client", Namespace: s.NS},
		Spec: sambav1.SambaTrustedCASpec{
			DomainRef:   sambav1.LocalRef{Name: "corp"},
			CASecretRef: corev1.LocalObjectReference{Name: "client-ca"},
		},
	}))
	s.Eventually("CA published", 2*time.Minute, func() error {
		ca := &sambav1.SambaTrustedCA{}
		if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "client"}, ca); err != nil {
			return err
		}
		if !meta.IsStatusConditionTrue(ca.Status.Conditions, "Ready") {
			return fmt.Errorf("not ready")
		}
		return nil
	})

	// Bind the account to the certificate: Administrator's UPN matches the certificate's UPN SAN.
	upn := "administrator@" + realm
	_, err = s.DCExec(pod, bytes.NewReader([]byte(
		"dn: CN=Administrator,CN=Users,"+base+"\nchangetype: modify\nreplace: userPrincipalName\nuserPrincipalName: "+upn+"\n")),
		"ldbmodify", "-H", "/var/lib/samba/private/sam.ldb")
	s.must(err)

	// The KDC builds its PKINIT anchors from NTAuth at boot, so restart the DC after publishing the CA.
	s.must(env.Client.Delete(s.ctx, s.Pod(pod)))

	// Mint the user certificate (external CA would do this in production) and write it into the pod.
	userCrt, userKey, err := pkinit.ClientCert(caCert, caKey, upn, 24*time.Hour)
	s.must(err)

	t.Run("certificate-logon-yields-tgt", func(t *testing.T) {
		s.Eventually("kinit -X succeeds", 4*time.Minute, func() error {
			// Place the identity and anchors in the pod (fresh each attempt: the pod may have restarted).
			for f, data := range map[string][]byte{"u.crt": userCrt, "u.key": userKey, "ca.crt": caPEM} {
				if _, err := s.DCExec(pod, bytes.NewReader(data), "sh", "-c", "cat > /tmp/"+f); err != nil {
					return err
				}
			}
			out, err := s.DCExec(pod, nil, "sh", "-c",
				"export KRB5CCNAME=/tmp/cc_pkinit; "+
					"kinit -X X509_user_identity=FILE:/tmp/u.crt,/tmp/u.key "+
					"-X X509_anchors=FILE:/var/lib/samba/private/pkinit/kdc.crt "+
					"-X X509_anchors=FILE:/tmp/ca.crt "+upn+" </dev/null && klist")
			if err != nil {
				return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
			}
			if !strings.Contains(out, "krbtgt/"+realm) {
				return fmt.Errorf("no TGT in cache: %s", out)
			}
			return nil
		})
	})
}
