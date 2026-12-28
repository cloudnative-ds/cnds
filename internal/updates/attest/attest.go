// Package attest signs and verifies the update catalog with cosign, as an OCI 1.1 referrer — the STANDARD, not a
// custom format. It calls cosign's OWN code path (sign.SignCmd / verify.VerifyCommand), so the produced artifact
// is byte-identical to what `cosign sign` writes: Harbor (≥2.15) and zot show it as a `signature.cosign`
// accessory, and `cosign verify` validates it. It is KEY-BASED and airgap-native: no Fulcio, no Rekor/tlog
// (TlogUpload=false, verify IgnoreTlog), no network beyond the registry. The mirror signs the `_catalog` after
// publishing it; the isolated-zone server verifies it before serving.
package attest

import (
	"context"
	"crypto"
	"fmt"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/sign"
	"github.com/sigstore/cosign/v3/cmd/cosign/cli/verify"
)

// Registry describes how to reach the target registry (shared by sign and verify).
type Registry struct {
	Username  string
	Password  string
	PlainHTTP bool   // registry speaks HTTP (an in-cluster registry without TLS)
	Insecure  bool   // skip TLS verification (self-signed registry)
	CACert    string // path to a CA bundle (PEM) to trust for the registry TLS — a private-CA (airgap) registry
}

func (r Registry) opts() options.RegistryOptions {
	o := options.RegistryOptions{
		AllowHTTPRegistry: r.PlainHTTP,
		AllowInsecure:     r.Insecure,
		RegistryCACert:    r.CACert,
	}
	if r.Username != "" || r.Password != "" {
		o.AuthConfig = authn.AuthConfig{Username: r.Username, Password: r.Password}
	}
	return o
}

// Sign signs the artifact at ref (e.g. "inreg.samba-corp.svc:5000/updates/corp:_catalog") with the cosign private
// key at keyRef, attaching the signature as an OCI 1.1 referrer. keyRef is anything cosign's --key accepts: a file
// path, "env://VAR", "k8s://ns/secret", or a KMS URI. pass is the key passphrase (nil/empty for a passphrase-less
// key). It never contacts Fulcio or Rekor.
func Sign(ctx context.Context, ref, keyRef string, pass []byte, reg Registry) error {
	ko := options.KeyOpts{
		KeyRef:   keyRef,
		PassFunc: func(bool) ([]byte, error) { return pass, nil },
	}
	so := options.SignOptions{
		Key:              keyRef,
		Upload:           true,
		TlogUpload:       false, // airgap: never upload to a transparency log
		SkipConfirmation: true,  // non-interactive
		Recursive:        false,
		Registry:         reg.opts(),
		RegistryExperimental: options.RegistryExperimentalOptions{
			RegistryReferrersMode: options.RegistryReferrersModeOCI11, // OCI 1.1 referrer, not the legacy .sig tag
		},
	}
	ro := &options.RootOptions{Timeout: 3 * time.Minute}
	if err := sign.SignCmd(ctx, ro, ko, so, []string{ref}); err != nil {
		return fmt.Errorf("cosign sign %s: %w", ref, err)
	}
	return nil
}

// Verify checks that ref carries a valid cosign signature from the public key at keyRef (a file path, "env://VAR",
// "k8s://ns/secret", or a KMS URI). It is offline and key-based: no transparency-log lookup. It returns nil only
// when a valid signature is present.
func Verify(ctx context.Context, ref, keyRef string, reg Registry) error {
	v := &verify.VerifyCommand{
		KeyRef:            keyRef,
		RegistryOptions:   reg.opts(),
		IgnoreTlog:        true, // airgap: no Rekor
		IgnoreSCT:         true, // key-based: no certificate transparency
		Offline:           true,
		ExperimentalOCI11: true, // read the signature from the OCI 1.1 referrer
		HashAlgorithm:     crypto.SHA256,
	}
	if err := v.Exec(ctx, []string{ref}); err != nil {
		return fmt.Errorf("cosign verify %s: %w", ref, err)
	}
	return nil
}
