package directoryctl

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
	"github.com/cloudnative-ds/cnds/internal/directory"
)

// CertPublishReconciler publishes issued S/MIME certificates into each enrollee's AD userCertificate
// attribute, so S/MIME encryption discovers recipients through the directory (GAL / LDAP). This is the
// end state of an AD CS template carrying the "publish certificate to Active Directory" flag — a flag the
// autoenrolling client does NOT self-apply against a CEP/CES (WSTEP) CA, so CNDS reconciles it from the PKI
// instead. It is opt-in per SambaCertEnrollment (spec.publishUserCertificate).
//
// No credential is needed: reading an issued certificate and listing serials on an OpenBao PKI mount are
// unauthenticated (certificates are public), and the write is a local ldb modify on this DC — no OpenBao
// token and no outbound LDAP bind (which the NTLM-hardened domain refuses anyway).
type CertPublishReconciler struct{ *Env }

// +kubebuilder:rbac:groups=cnds.dev,resources=sambacertenrollments,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=services,verbs=get

// httpClient builds an HTTP client whose dialer resolves Kubernetes service DNS names (<svc>.<ns>.svc[.
// cluster.local]) to the Service ClusterIP via the API server. A DC pod's resolver is the DC's own AD DNS
// (127.0.0.1:53), which does not know cluster service names, so an in-cluster OpenBao address like
// http://openbao.openbao.svc:8200 would otherwise never resolve from here. A literal IP or non-service host
// is dialed unchanged.
func (r *CertPublishReconciler) httpClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err == nil {
				if ip := r.resolveClusterService(ctx, host); ip != "" {
					addr = net.JoinHostPort(ip, port)
				}
			}
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
		}},
	}
}

// resolveClusterService maps a Kubernetes service DNS name to its Service ClusterIP via the API server, or
// returns "" for anything that is not a <svc>.<ns>.svc name (a literal IP, or an external host).
func (r *CertPublishReconciler) resolveClusterService(ctx context.Context, host string) string {
	h := strings.TrimSuffix(strings.TrimSuffix(host, "."), ".cluster.local")
	if !strings.HasSuffix(h, ".svc") {
		return ""
	}
	parts := strings.Split(strings.TrimSuffix(h, ".svc"), ".")
	if len(parts) != 2 {
		return ""
	}
	var svc corev1.Service
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: parts[0], Namespace: parts[1]}, &svc); err != nil {
		return ""
	}
	if svc.Spec.ClusterIP == "" || svc.Spec.ClusterIP == corev1.ClusterIPNone {
		return ""
	}
	return svc.Spec.ClusterIP
}

// Reconcile publishes, for an enabled SambaCertEnrollment of this DC's domain, every issued S/MIME cert into
// its enrollee's userCertificate, then requeues after the resync period — there is no OpenBao event stream,
// so publication is a poll (the controller pattern), eventual within one resync interval.
func (r *CertPublishReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var ce sambav1.SambaCertEnrollment
	if err := r.Reader.Get(ctx, req.NamespacedName, &ce); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if ce.Spec.DomainRef.Name != r.Domain ||
		ce.Spec.PublishUserCertificate == nil || !*ce.Spec.PublishUserCertificate ||
		!ce.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	if err := r.publish(ctx, &ce); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: r.Resync}, nil
}

// publish lists the PKI's issued certs and, for each S/MIME certificate (emailProtection EKU + an rfc822
// email), adds it to the matching user's userCertificate when absent. A cert that momentarily cannot be read
// or whose mail matches no user is skipped, never failing the whole pass.
func (r *CertPublishReconciler) publish(ctx context.Context, ce *sambav1.SambaCertEnrollment) error {
	addr, mount := ce.Spec.OpenBao.Address, ce.Spec.OpenBao.Mount
	token, err := r.publishToken(ctx, ce)
	if err != nil {
		return err
	}
	hc := r.httpClient()
	serials, err := baoListCertSerials(ctx, hc, addr, mount, token)
	if err != nil {
		return err
	}
	for _, serial := range serials {
		der, err := baoReadCertDER(ctx, hc, addr, mount, serial, token)
		if err != nil || der == nil {
			continue
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		email := smimeEmail(cert)
		if email == "" {
			continue
		}
		entries, err := r.LDB.Search(ctx, r.BaseDN, "sub", "(mail="+ldapEscapeFilter(email)+")", "userCertificate")
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			continue
		}
		e := entries[0]
		already := slices.Contains(e.Attrs["usercertificate"], string(der))
		if already {
			continue
		}
		mod := directory.NewModify(e.DN, directory.Change{Op: "add", Attr: "userCertificate", Values: []string{string(der)}})
		if err := r.LDB.Modify(ctx, mod); err != nil {
			if isAttrValueExists(err) {
				continue // another DC or a prior pass already added it (idempotent)
			}
			return fmt.Errorf("publish userCertificate for %s: %w", email, err)
		}
	}
	return nil
}

// smimeEmail returns the rfc822 SAN of an S/MIME certificate (one carrying the emailProtection EKU), or "".
// Only such certs are published: userCertificate is the attribute recipients' clients read to encrypt S/MIME
// mail, so a logon/machine cert does not belong there.
func smimeEmail(c *x509.Certificate) string {
	hasEmailProt := slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageEmailProtection)
	if !hasEmailProt || len(c.EmailAddresses) == 0 {
		return ""
	}
	return c.EmailAddresses[0]
}

func isAttrValueExists(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "already exists") || strings.Contains(s, "value exists") ||
		strings.Contains(s, "attribute or value")
}

// ldapEscapeFilter escapes the RFC 4515 metacharacters in an assertion value.
func ldapEscapeFilter(s string) string {
	return strings.NewReplacer(`\`, `\5c`, `*`, `\2a`, `(`, `\28`, `)`, `\29`, "\x00", `\00`).Replace(s)
}

// baoListCertSerials lists issued-certificate serials on a PKI mount. The list endpoint is unauthenticated.
// publishToken reads the read-only OpenBao token from the referenced Secret (same namespace as the
// SambaCertEnrollment). Empty when unset — the individual-cert reads are unauthenticated, only the list needs
// it, so an unset token simply means the list will fail and nothing is published (surfaced as an error).
func (r *CertPublishReconciler) publishToken(ctx context.Context, ce *sambav1.SambaCertEnrollment) (string, error) {
	ref := ce.Spec.OpenBao.PublishTokenSecretRef
	if ref == nil || ref.Name == "" {
		return "", nil
	}
	var sec corev1.Secret
	if err := r.Reader.Get(ctx, types.NamespacedName{Name: ref.Name, Namespace: ce.Namespace}, &sec); err != nil {
		return "", fmt.Errorf("read publish token secret %s: %w", ref.Name, err)
	}
	key := ref.Key
	if key == "" {
		key = "token"
	}
	return strings.TrimSpace(string(sec.Data[key])), nil
}

func baoListCertSerials(ctx context.Context, hc *http.Client, addr, mount, token string) ([]string, error) {
	u := strings.TrimRight(addr, "/") + "/v1/" + mount + "/certs?list=true"
	raw, code, err := baoGet(ctx, hc, u, token)
	if err != nil {
		return nil, fmt.Errorf("openbao list certs: %w", err)
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("openbao list certs: HTTP %d", code)
	}
	var out struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out.Data.Keys, nil
}

// baoReadCertDER reads one issued certificate (unauthenticated) and returns its DER bytes, or nil if the
// certificate is not readable (so the caller skips it rather than failing the pass).
func baoReadCertDER(ctx context.Context, hc *http.Client, addr, mount, serial, token string) ([]byte, error) {
	u := strings.TrimRight(addr, "/") + "/v1/" + mount + "/cert/" + serial
	raw, code, err := baoGet(ctx, hc, u, token)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, nil
	}
	var out struct {
		Data struct {
			Certificate string `json:"certificate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	block, _ := pem.Decode([]byte(out.Data.Certificate))
	if block == nil {
		return nil, nil
	}
	return block.Bytes, nil
}

func baoGet(ctx context.Context, hc *http.Client, url, token string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return raw, resp.StatusCode, nil
}
