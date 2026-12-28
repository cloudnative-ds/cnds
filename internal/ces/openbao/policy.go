package openbao

import (
	"context"

	"github.com/Exonical/go-ces/backend"
)

// Template is one enrollment template advertised by CEP; Name is both the template name sent back by the
// Windows client in the CES request and the OpenBao PKI role used to sign (templateName -> role).
type Template struct {
	Name     string // = PKI role
	PolicyID string // a GUID the client keys the policy on; stable per template
	Kind     string // "machine" (default), or a user-scope kind ("user", "logon", "logonsid"); drives the CEP
	// subject/general flags so the right Windows autoenrollment engine (computer vs per-user) selects it.
}

// PolicyConfig configures the CEP PolicyProvider.
type PolicyConfig struct {
	Templates []Template
	CESURIs   []string    // CES endpoint URIs advertised to clients
	CAName    string      // display name of the issuing CA
	PolicyID  string      // response-level policy id; a stable GUID matching the autoenroll GPO PolicyServer
	Profile   CertProfile // validity/renewal advertised in CEP; MUST match the CEL role (zero = DefaultCertProfile)
}

// PolicyProvider implements go-ces backend.PolicyProvider for an OpenBao-backed CA. It fetches the CA
// certificate from the Signer so the advertised policy carries the real issuer.
type PolicyProvider struct {
	cfg    PolicyConfig
	signer *Signer
}

// NewPolicyProvider builds a PolicyProvider; signer supplies the CA certificate.
func NewPolicyProvider(cfg PolicyConfig, signer *Signer) *PolicyProvider {
	return &PolicyProvider{cfg: cfg, signer: signer}
}

// GetPolicies advertises the configured templates, the issuing CA (fetched live) and the OID table.
func (p *PolicyProvider) GetPolicies(ctx context.Context) (*backend.PolicyResponse, error) {
	var caDER []byte
	if p.signer != nil {
		caDER, _ = p.signer.CACertificate(ctx) // best-effort: advertise even if the CA is momentarily unreachable
	}
	caName := p.cfg.CAName
	if caName == "" {
		caName = "cnds CA"
	}
	profile := p.cfg.Profile
	if profile.ValiditySeconds == 0 {
		profile = DefaultCertProfile
	}
	// CA reference IDs are 1-based (a real ADCS uses 1; 0 reads as unset to the Windows client).
	const caRef = 1
	resp := &backend.PolicyResponse{
		PolicyID: p.cfg.PolicyID, // response-level id (GUID, = GPO PolicyServer); distinct from the per-template OID
		CAs: []backend.CertificateAuthority{{
			ID: caRef, CommonName: caName, Certificate: caDER, URIs: p.cfg.CESURIs,
		}},
	}
	ref := 1
	for _, t := range p.cfg.Templates {
		// The template's own OID in group 9 (CRYPT_TEMPLATE_OID_GROUP_ID). policyOIDReference MUST point
		// here (not at the template-NAME extension OID in group 6), and the oIDs collection carries only
		// the OIDs actually referenced — mirroring a real ADCS GetPoliciesResponse (ref: UCM policy_builder).
		tmplRef := ref
		resp.OIDs = append(resp.OIDs, backend.OIDDefinition{
			ReferenceID: tmplRef, Value: t.PolicyID, Group: 9, DefaultName: t.Name,
		})
		ref++
		// The CertificateTemplateOID extension (szOID_CERTIFICATE_TEMPLATE, group 6): its value is the
		// template OID + version, which CertEnroll copies into the enrollment request so CES knows the
		// template. Windows rejects a policy whose attributes/extensions is nil (ERROR_INVALID_DATA).
		var exts []backend.PolicyExtension
		extDER, err := TemplateExtensionDER(t.Name)
		if err == nil {
			extRef := ref
			resp.OIDs = append(resp.OIDs, backend.OIDDefinition{
				ReferenceID: extRef, Value: "1.3.6.1.4.1.311.21.7", Group: 6, DefaultName: "Certificate Template Information",
			})
			ref++
			exts = []backend.PolicyExtension{{OIDReference: extRef, Critical: false, Value: extDER}}
		}
		// CEP template flags decide which Windows autoenrollment engine (computer vs per-user) selects the
		// template and how the subject is built. Machine (default): DNS-as-CN + DNS-SAN with GeneralMachineType
		// — the subjectless CSR the machine engine sends, named by the CA from the authenticated host. User:
		// build the subject from the directory (fully-distinguished name) plus a UPN SAN, and a non-machine
		// generalFlags so the per-user engine treats it as a user template (a MachineType template is invisible
		// to per-user autoenrollment).
		subjectFlags, generalFlags := uint32(0x18000000), uint32(0x00000040)
		if t.Kind == "user" || t.Kind == "logon" || t.Kind == "logonsid" || t.Kind == "smime" {
			subjectFlags = 0x82000000 // SUBJECT_REQUIRE_DIRECTORY_PATH (0x80000000) | SUBJECT_ALT_REQUIRE_UPN (0x02000000)
			generalFlags = 0x00000000 // not GeneralMachineType: user-typed template
		}
		// CT_FLAG_PUBLISH_TO_DS (0x8): the per-user autoenrollment engine publishes the issued certificate to
		// the enrollee's own AD userCertificate attribute (the default Personal-Information DACL lets SELF write
		// it — no CA write, no delegation). Only for smime: that is the certificate other users look up in the
		// directory to ENCRYPT S/MIME mail to this user. A logon/plain-user cert is not an email credential, so
		// it is not published (keeps userCertificate to the one cert recipients should encrypt to).
		enrollFlags := uint32(0)
		if t.Kind == "smime" {
			enrollFlags = 0x00000008
		}
		resp.Policies = append(resp.Policies, backend.CertificateEnrollmentPolicy{
			PolicyID:      t.PolicyID,
			CommonName:    t.Name,
			PolicySchema:  2, // RSA/legacy-CSP path: schema 2, keySpec set, hash/algorithm refs nil.
			OIDReferences: []int{tmplRef},
			CAReferences:  []int{caRef},
			Attributes: backend.PolicyAttributes{
				CommonName: t.Name, KeySpec: 1, KeyLength: 2048,
				ValiditySeconds:  profile.ValiditySeconds,
				RenewalSeconds:   profile.RenewalSeconds,
				PermissionEnroll: true, PermissionAutoEnroll: true,
				SubjectNameFlags: subjectFlags,
				GeneralFlags:     generalFlags,
				EnrollmentFlags:  enrollFlags,
				CryptoProviders:  []string{"Microsoft Enhanced RSA and AES Cryptographic Provider"},
				Extensions:       exts,
			},
		})
	}
	return resp, nil
}
