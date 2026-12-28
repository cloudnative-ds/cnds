package agent

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/cloudnative-ds/cnds/internal/directory"
	"github.com/cloudnative-ds/cnds/internal/gmsa"
)

// GMSA sidecar configuration, from the environment.
const (
	gmsaDNEnv        = "CNDS_GMSA_DN"        // DN of the gMSA
	gmsaRealmEnv     = "CNDS_GMSA_REALM"     // upper-case realm
	gmsaDNSHostEnv   = "CNDS_GMSA_DNSHOST"   // gMSA dNSHostName (for the salt)
	gmsaDCEnv        = "CNDS_GMSA_DC"        // DC FQDN to query (ldap://)
	gmsaAccountEnv   = "CNDS_GMSA_ACCOUNT"   // sAMAccountName written into the keytab (e.g. websvc$)
	gmsaOutEnv       = "CNDS_GMSA_KEYTAB"    // output keytab path
	gmsaViewerKtEnv  = "CNDS_GMSA_VIEWER_KT" // keytab of the viewer identity (kinit -k); empty = use KRB5CCNAME
	gmsaViewerEnv    = "CNDS_GMSA_VIEWER"    // viewer principal for kinit -k
	gmsaRefreshEnv   = "CNDS_GMSA_REFRESH"   // refresh interval (e.g. 1h); "once" runs a single cycle
	gmsaSecretEnv    = "CNDS_GMSA_SECRET"    // output Secret name (instead of a file)
	gmsaNamespaceEnv = "POD_NAMESPACE"
	gmsaOwnerUIDEnv  = "CNDS_GMSA_UID"   // SambaGMSA UID, for the keytab Secret owner reference
	gmsaOwnerEnv     = "CNDS_GMSA_OWNER" // SambaGMSA name
	gmsaManagedPwAtt = "msDS-ManagedPassword"
	gmsaKVNOAtt      = "msDS-KeyVersionNumber"
)

// GMSAKeytab maintains a keytab for a Group Managed Service Account: it fetches the rotating managed password
// over LDAP/GSSAPI as an authorized viewer, derives the Kerberos keys and writes the keytab, refreshing on a
// schedule. It is the Linux consumer of a gMSA.
func (a *Agent) GMSAKeytab(ctx context.Context) error {
	dn := os.Getenv(gmsaDNEnv)
	realm := os.Getenv(gmsaRealmEnv)
	if dn == "" || realm == "" || (os.Getenv(gmsaOutEnv) == "" && os.Getenv(gmsaSecretEnv) == "") {
		return fmt.Errorf("CNDS_GMSA_{DN,REALM} and one of {KEYTAB,SECRET} are required")
	}
	refresh := os.Getenv(gmsaRefreshEnv)
	for {
		err := a.refreshGMSA(ctx)
		if err != nil {
			log.Printf("cnds gmsa-keytab: %v", err)
		} else {
			log.Printf("cnds gmsa-keytab: wrote keytab")
		}
		if refresh == "once" {
			return err
		}
		// After a success, wait the full interval; after a failure (e.g. the provider's machine account is
		// not yet an authorized viewer, right after joining), retry soon so delivery is prompt.
		d := 15 * time.Second
		if err == nil {
			if d, err = time.ParseDuration(refresh); err != nil || d <= 0 {
				d = time.Hour
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(d):
		}
	}
}

func (a *Agent) refreshGMSA(ctx context.Context) error {
	dc := os.Getenv(gmsaDCEnv)
	dn := os.Getenv(gmsaDNEnv)
	realm := os.Getenv(gmsaRealmEnv)
	account := os.Getenv(gmsaAccountEnv)
	// Obtain a ticket as the viewer: from its keytab, or rely on an existing ccache (KRB5CCNAME).
	if kt := os.Getenv(gmsaViewerKtEnv); kt != "" {
		if _, stderr, err := a.Runner.Run(ctx, "", "kinit", "-k", "-t", kt, os.Getenv(gmsaViewerEnv)); err != nil {
			return fmt.Errorf("kinit viewer: %w: %s", err, lastLines(stderr, 2))
		}
	}
	out, stderr, err := a.Runner.Run(ctx, "", "ldbsearch", "-H", "ldap://"+dc, "-k", "yes",
		"-b", dn, "-s", "base", gmsaManagedPwAtt, gmsaKVNOAtt)
	if err != nil {
		return fmt.Errorf("ldbsearch gMSA: %w: %s", err, lastLines(stderr, 2))
	}
	entries, err := directory.ParseLDIF(out)
	if err != nil || len(entries) == 0 {
		return fmt.Errorf("gMSA %s not returned", dn)
	}
	blob := entries[0].First(gmsaManagedPwAtt)
	if blob == "" {
		return fmt.Errorf("msDS-ManagedPassword empty (viewer not authorized?)")
	}
	kvno := 1
	if v := entries[0].First(gmsaKVNOAtt); v != "" {
		kvno, _ = strconv.Atoi(strings.TrimSpace(v))
	}
	cur, err := gmsa.CurrentPassword([]byte(blob))
	if err != nil {
		return err
	}
	pw := gmsa.AESPassword(cur)
	salt := gmsa.ComputerSalt(realm, os.Getenv(gmsaDNSHostEnv))
	k256, err := gmsa.StringToKeyAES(pw, salt, 32)
	if err != nil {
		return err
	}
	k128, err := gmsa.StringToKeyAES(pw, salt, 16)
	if err != nil {
		return err
	}
	kt := gmsa.Keytab(account, realm, kvno, map[int][]byte{gmsa.EtypeAES256: k256, gmsa.EtypeAES128: k128})
	if secret := os.Getenv(gmsaSecretEnv); secret != "" {
		return writeKeytabSecret(ctx, os.Getenv(gmsaNamespaceEnv), secret, kt)
	}
	out2 := os.Getenv(gmsaOutEnv)
	if err := a.FS.WriteFile(out2+".new", kt, 0o640); err != nil {
		return err
	}
	return a.FS.Rename(out2+".new", out2)
}

// writeKeytabSecret stores the keytab in a Secret (key "krb5.keytab") for consumers to mount. It overwrites
// by delete-then-create, so the provider's ServiceAccount needs only "create" and "delete" — never "get",
// "patch" or "update". That matters because a "patch"/"update"/"get" response returns the Secret's content:
// granting any of those to the provider would force the operator to hold it too (RBAC escalation), letting
// the operator read Secrets. With create+delete the operator that authorizes the provider reads nothing
// . The provider stamps the owner reference itself so the Secret is still garbage-collected.
func writeKeytabSecret(ctx context.Context, namespace, name string, keytab []byte) error {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	sec := &corev1.Secret{
		Name: name, Namespace: namespace, Labels: map[string]string{
			"app.kubernetes.io/name": "samba-gmsa-keytab", "app.kubernetes.io/managed-by": "cnds",
		},
		Data: map[string][]byte{"krb5.keytab": keytab},
	}
	if uid := os.Getenv(gmsaOwnerUIDEnv); uid != "" {
		sec.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "cnds.dev/v1alpha1", Kind: "SambaGMSA",
			Name: os.Getenv(gmsaOwnerEnv), UID: k8stypes.UID(uid),
		}}
	}
	_ = cs.CoreV1().Secrets(namespace).Delete(ctx, name, metav1.DeleteOptions{})
	_, err = cs.CoreV1().Secrets(namespace).Create(ctx, sec, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		_ = cs.CoreV1().Secrets(namespace).Delete(ctx, name, metav1.DeleteOptions{})
		_, err = cs.CoreV1().Secrets(namespace).Create(ctx, sec, metav1.CreateOptions{})
	}
	return err
}
