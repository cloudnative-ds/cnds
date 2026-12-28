package openbao

import "context"

type ctxKey int

const (
	machineNameKey ctxKey = iota
	identityKey
)

// Identity is the Kerberos-authenticated caller's directory identity. Name is the sAMAccountName
// ($-stripped machine/user account name), Realm is the lower-cased Kerberos realm. IsMachine records whether
// the authenticated principal was a machine account (its sAMAccountName ended in '$') — the Signer binds the
// requested template's scope to this so a machine account cannot obtain a user certificate, or vice versa
// (S-01). The Signer uses Name/Realm to name a USER certificate (CN = Name, SAN = Name@Realm UPN) — never
// from the attacker-controlled CSR.
type Identity struct {
	Name      string
	Realm     string
	IsMachine bool
	// SID is the account's security identifier, read from the Kerberos PAC after the ticket is validated. It
	// is the strong certificate mapping (KB5014754) the Signer stamps into a logon certificate so the KDC
	// binds it to the account; empty when the PAC carried none (e.g. non-Kerberos dev auth).
	SID string
}

// WithIdentity carries the authenticated caller's directory identity (used for user-scope templates).
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey, id)
}

// identityFromContext returns the Identity set by WithIdentity, or ok=false when absent.
func identityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey).(Identity)
	return id, ok
}

// IdentityFromContext is the exported form, so the Kerberos layer can read back the Identity it set and
// augment it (e.g. attach the PAC SID once the ticket is validated).
func IdentityFromContext(ctx context.Context) (Identity, bool) { return identityFromContext(ctx) }

// WithMachineName returns a context carrying the Kerberos-authenticated caller's machine FQDN. The Signer
// uses it as the certificate subject (CN + DNS SAN): a Windows machine-autoenrollment template sets no
// ENROLLEE_SUPPLIES_SUBJECT bit, so the CSR it submits is subjectless by design and the enrolling CA must
// supply the name from the authenticated directory identity — never from the (attacker-controlled) CSR.
func WithMachineName(ctx context.Context, fqdn string) context.Context {
	return context.WithValue(ctx, machineNameKey, fqdn)
}

// machineNameFromContext returns the FQDN set by WithMachineName, or "" when the caller is unauthenticated
// or non-Kerberos (e.g. mtls/none dev modes), in which case the Signer falls back to the CSR subject.
func machineNameFromContext(ctx context.Context) string {
	s, _ := ctx.Value(machineNameKey).(string)
	return s
}
