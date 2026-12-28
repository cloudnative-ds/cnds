//go:build e2e

package e2e

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestPKI covers SambaTrustedCA: an external CA certificate is published into the domain's PKI trust stores
// (NTAuthCertificates + Certification Authorities), server-side. Actual certificate logon (PKINIT) needs a
// KDC certificate and is a separate increment.
func TestPKI(t *testing.T) {
	s := NewSuite(t, "PKI")
	const realm = "PKI.CNDS.TEST"
	const sam = "/var/lib/samba/private/sam.ldb"
	const pks = "CN=Public Key Services,CN=Services,CN=Configuration,DC=pki,DC=cnds,DC=test"
	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, "PKI", func(d *sambav1.SambaDomain) {
		d.Spec.Management = sambav1.ManagementManaged
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))
	s.WaitReady("corp", 5*time.Minute)

	caPEM, serial := genCA(t, "cnds e2e CA")
	s.must(env.Client.Create(s.ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "ext-ca", Namespace: s.NS},
		Data:       map[string][]byte{"ca.crt": caPEM},
	}))

	ca := &sambav1.SambaTrustedCA{ObjectMeta: metav1.ObjectMeta{Name: "ext", Namespace: s.NS},
		Spec: sambav1.SambaTrustedCASpec{
			DomainRef:   sambav1.LocalRef{Name: "corp"},
			CASecretRef: corev1.LocalObjectReference{Name: "ext-ca"},
		}}
	s.must(env.Client.Create(s.ctx, ca))

	t.Run("published-to-ntauth-and-root-store", func(t *testing.T) {
		s.Eventually("CA Ready", 2*time.Minute, func() error {
			if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "ext"}, ca); err != nil {
				return err
			}
			if !meta.IsStatusConditionTrue(ca.Status.Conditions, "Ready") {
				if c := meta.FindStatusCondition(ca.Status.Conditions, "Ready"); c != nil {
					return fmt.Errorf("%s: %s", c.Reason, c.Message)
				}
				return fmt.Errorf("no Ready condition")
			}
			return nil
		})
		if len(ca.Status.PublishedSerials) != 1 || !strings.EqualFold(ca.Status.PublishedSerials[0], serial) {
			t.Fatalf("published serials = %v, want [%s]", ca.Status.PublishedSerials, serial)
		}
		// NTAuthCertificates holds a cACertificate value.
		out, err := s.DCExec("corp-dc-0", nil, "ldbsearch", "-H", sam,
			"-b", "CN=NTAuthCertificates,"+pks, "-s", "base", "cACertificate")
		if err != nil || !strings.Contains(out, "cACertificate") {
			t.Fatalf("NTAuthCertificates missing cACertificate: %v\n%s", err, out)
		}
		// A per-CA object exists under Certification Authorities.
		if len(ca.Status.RootStoreDNs) != 1 {
			t.Fatalf("root store DNs = %v", ca.Status.RootStoreDNs)
		}
		root, err := s.DCExec("corp-dc-0", nil, "ldbsearch", "-H", sam,
			"-b", ca.Status.RootStoreDNs[0], "-s", "base", "cACertificate")
		if err != nil || !strings.Contains(root, "cACertificate") {
			t.Fatalf("root store object missing: %v\n%s", err, root)
		}
	})

	t.Run("deletion-removes-objects", func(t *testing.T) {
		rootDN := ca.Status.RootStoreDNs[0]
		s.must(env.Client.Delete(s.ctx, ca))
		s.Eventually("CA objects gone", 2*time.Minute, func() error {
			if s.Exists(&sambav1.SambaTrustedCA{}, "ext") {
				return fmt.Errorf("resource present")
			}
			// A deleted base DN makes ldbsearch print "No such Base DN: <dn>" (which echoes the name), so
			// presence is judged by the actual result line "dn: <DN>", not by a substring of the error.
			nt, _ := s.DCExec("corp-dc-0", nil, "ldbsearch", "-H", sam,
				"-b", "CN=NTAuthCertificates,"+pks, "-s", "base", "dn")
			if strings.Contains(nt, "dn: CN=NTAuthCertificates") {
				return fmt.Errorf("NTAuthCertificates still present")
			}
			rt, _ := s.DCExec("corp-dc-0", nil, "ldbsearch", "-H", sam, "-b", rootDN, "-s", "base", "dn")
			if strings.Contains(rt, "dn: "+rootDN) {
				return fmt.Errorf("root store object still present")
			}
			return nil
		})
	})
}

// genCA returns a self-signed CA certificate in PEM and its serial (upper-case hex).
func genCA(t *testing.T, cn string) ([]byte, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return pemBytes, strings.ToUpper(serial.Text(16))
}
