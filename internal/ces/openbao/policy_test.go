package openbao

import (
	"context"
	"testing"
)

// TestCEPTemplateFlagsByScope pins the CEP subject/general flags per template scope. The flags decide which
// Windows autoenrollment engine selects the template: a machine-typed template is invisible to the per-user
// engine, so a user-scope template (user, logon, and the strong-mapping logonsid) MUST carry the user flags —
// otherwise a user could never autoenroll a PKINIT logon certificate.
func TestCEPTemplateFlagsByScope(t *testing.T) {
	p := NewPolicyProvider(PolicyConfig{Templates: []Template{
		{Name: "Machine", PolicyID: TemplateOID("Machine"), Kind: "machine"},
		{Name: "User", PolicyID: TemplateOID("User"), Kind: "user"},
		{Name: "Logon", PolicyID: TemplateOID("Logon"), Kind: "logonsid"},
	}}, nil)

	resp, err := p.GetPolicies(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Policies) != 3 {
		t.Fatalf("want 3 advertised policies, got %d", len(resp.Policies))
	}
	flags := map[string]struct{ subj, gen uint32 }{}
	for _, pol := range resp.Policies {
		flags[pol.CommonName] = struct{ subj, gen uint32 }{pol.Attributes.SubjectNameFlags, pol.Attributes.GeneralFlags}
	}

	const machineSubj, userSubj = uint32(0x18000000), uint32(0x82000000)
	if f := flags["Machine"]; f.subj != machineSubj {
		t.Errorf("Machine subjectFlags = %#x, want machine %#x", f.subj, machineSubj)
	}
	for _, n := range []string{"User", "Logon"} {
		f := flags[n]
		if f.subj != userSubj {
			t.Errorf("%s subjectFlags = %#x, want user-type %#x (must enroll via the per-user engine)", n, f.subj, userSubj)
		}
		if f.gen != 0 {
			t.Errorf("%s GeneralFlags = %#x, want 0 (not GeneralMachineType)", n, f.gen)
		}
	}
}
