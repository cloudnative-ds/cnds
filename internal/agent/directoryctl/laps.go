package directoryctl

import (
	"context"
	"fmt"
	"strings"

	ctrl "sigs.k8s.io/controller-runtime"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// lapsComputerClassGUID is the well-known schemaIDGUID of the AD `computer` class, used as the inherited
// object type so the self-write ACE applies only to computer objects below the grant point.
const lapsComputerClassGUID = "bf967a86-0de6-11d0-a285-00aa003049e2"

// lapsSelfWriteAttrs are the attributes a machine must write on its own object to back up its local
// administrator password in cleartext mode (the encrypted attributes would be added here too once Samba
// serves GKDI group keys for DPAPI-NG).
var lapsSelfWriteAttrs = []string{"msLAPS-Password", "msLAPS-PasswordExpirationTime", "msLAPS-CurrentPasswordVersion"}

// LAPSReconciler extends the AD schema with the Windows LAPS (msLAPS-*) attributes when the domain opts in
// (spec.directory.laps.schemaExtension). Managed domains only, and only on the PDC-emulator holder — the
// schema master and the single directory writer (S-04). The extension is applied with the local ldb tools
// (dsdb:schema update allowed) and is IDEMPOTENT: once the marker attribute exists the reconcile is a no-op.
// It is also IRREVERSIBLE — an AD schema extension cannot be removed — which is why it is gated behind an
// explicit domain opt-in and documented as backup-first.
//
// The operator only prepares the directory. The local administrator password is rotated and written by the
// built-in Windows LAPS client (driven by a GPO), and read back with the native Windows tooling
// (Get-LapsADPassword). No password ever flows through the operator or a Kubernetes Secret.
type LAPSReconciler struct{ *Env }

// lapsMarkerAttr is the attribute whose presence in the schema proves the extension has been applied.
const lapsMarkerAttr = "msLAPS-EncryptedPassword"

func (r *LAPSReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	d := &sambav1.SambaDomain{}
	if err := r.Client.Get(ctx, req.NamespacedName, d); err != nil {
		return ctrl.Result{}, ignoreGone(err)
	}
	if d.Name != r.Domain || d.Spec.Management != sambav1.ManagementManaged {
		return ctrl.Result{}, nil
	}
	if d.Spec.Directory.LAPS == nil || !d.Spec.Directory.LAPS.SchemaExtension {
		return ctrl.Result{}, nil
	}
	if !r.isDirectoryWriter(ctx) {
		return notWriterResult, nil
	}

	present, err := r.lapsSchemaPresent(ctx)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !present {
		if err := r.applyLAPSSchema(ctx); err != nil {
			r.Recorder.Eventf(d, nil, "Warning", "LAPSSchemaExtensionFailed", "LAPSSchemaExtensionFailed", err.Error())
			return ctrl.Result{}, err
		}
		// applyLAPSSchema reloads the running Samba (schemaUpdateNow) so the attributes are served immediately,
		// without a DC restart.
		r.Recorder.Eventf(d, nil, "Normal", "LAPSSchemaExtended", "LAPSSchemaExtended",
			"Windows LAPS (msLAPS-*) schema attributes added and served live")
	}

	// Let every machine write its own LAPS attributes (the Set-LapsADComputerSelfPermission step), granted at
	// the domain root and inherited by computer objects wherever they live. Idempotent.
	added, err := r.ensureLAPSSelfPermission(ctx)
	if err != nil {
		r.Recorder.Eventf(d, nil, "Warning", "LAPSSelfPermissionFailed", "LAPSSelfPermissionFailed", err.Error())
		return ctrl.Result{}, err
	}
	if added {
		r.Recorder.Eventf(d, nil, "Normal", "LAPSSelfPermissionGranted", "LAPSSelfPermissionGranted",
			"computers may now write their own msLAPS attributes (self-write ACE on the domain root)")
	}
	return ctrl.Result{RequeueAfter: r.Resync}, nil
}

// ensureLAPSSelfPermission grants "Principal Self" the right to write the LAPS attributes on computer
// objects, at the domain root with inheritance. Returns whether it added the ACE (false = already present).
func (r *LAPSReconciler) ensureLAPSSelfPermission(ctx context.Context) (bool, error) {
	var sddl strings.Builder
	var firstGUID string
	for _, a := range lapsSelfWriteAttrs {
		g, err := r.schemaIDGUID(ctx, a)
		if err != nil {
			return false, fmt.Errorf("schemaIDGUID %s: %w", a, err)
		}
		if firstGUID == "" {
			firstGUID = g
		}
		// OA ACE: allow (A) write-property (WP) of attribute <g>, inherited (CI) to child objects only (IO)
		// of the computer class, for Principal Self (PS).
		fmt.Fprintf(&sddl, "(OA;CIIO;WP;%s;%s;PS)", g, lapsComputerClassGUID)
	}
	// Idempotent: skip if the first attribute's self-write ACE is already on the domain-root descriptor.
	if cur, _, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "dsacl", "get", "--objectdn="+r.BaseDN); err == nil {
		if strings.Contains(strings.ToLower(cur), strings.ToLower(firstGUID)) {
			return false, nil
		}
	}
	if _, stderr, err := r.LDB.Runner.Run(ctx, "", "samba-tool", "dsacl", "set", "--objectdn="+r.BaseDN, "--sddl="+sddl.String()); err != nil {
		return false, fmt.Errorf("dsacl set: %w: %s", err, firstLine(stderr))
	}
	return true, nil
}

// schemaIDGUID returns the schemaIDGUID of an attribute (by lDAPDisplayName) as a GUID string, reading the
// 16 raw bytes from the schema and formatting them in the standard mixed-endian layout.
func (r *LAPSReconciler) schemaIDGUID(ctx context.Context, ldapName string) (string, error) {
	es, err := r.LDB.Search(ctx, "CN=Schema,CN=Configuration,"+r.BaseDN, "one",
		"(lDAPDisplayName="+ldapName+")", "schemaIDGUID")
	if err != nil {
		return "", err
	}
	if len(es) == 0 {
		return "", fmt.Errorf("attribute %s not found in schema", ldapName)
	}
	v := es[0].First("schemaIDGUID")
	// ldbsearch renders schemaIDGUID with its GUID syntax handler as the standard string form
	// (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx), which is already what SDDL expects; use it directly. Fall back
	// to formatting raw 16 bytes if a build ever returns the binary form.
	if len(v) == 36 && strings.Count(v, "-") == 4 {
		return strings.ToLower(v), nil
	}
	return lapsFormatGUID([]byte(v))
}

// lapsFormatGUID formats a 16-byte AD GUID (schemaIDGUID) in the standard string layout: the first three
// fields are little-endian, the last two big-endian.
func lapsFormatGUID(b []byte) (string, error) {
	if len(b) != 16 {
		return "", fmt.Errorf("GUID is %d bytes, want 16", len(b))
	}
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]), nil
}

// lapsSchemaPresent reports whether the LAPS attributes already exist in the schema.
func (r *LAPSReconciler) lapsSchemaPresent(ctx context.Context) (bool, error) {
	schemaDN := "CN=Schema,CN=Configuration," + r.BaseDN
	es, err := r.LDB.Search(ctx, schemaDN, "one", "(lDAPDisplayName="+lapsMarkerAttr+")", "lDAPDisplayName")
	if err != nil {
		return false, err
	}
	return len(es) > 0, nil
}

// applyLAPSSchema applies the extension in the required order: control-access right, then the attribute
// definitions, then the computer-class link. Each LDIF has its domain placeholder rewritten to the domain
// root DN, exactly as the reference installer does.
func (r *LAPSReconciler) applyLAPSSchema(ctx context.Context) error {
	base := r.BaseDN
	if err := r.LDB.AddSchema(ctx, strings.ReplaceAll(lapsExtendedRightsLDIF, lapsDomainPlaceholder, base)); err != nil {
		return err
	}
	if err := r.LDB.AddSchema(ctx, strings.ReplaceAll(lapsSchemaLDIF, lapsDomainPlaceholder, base)); err != nil {
		return err
	}
	if err := r.LDB.ModifySchema(ctx, strings.ReplaceAll(lapsComputerLDIF, lapsDomainPlaceholder, base)); err != nil {
		return err
	}
	// Reload the running Samba so it serves the new attributes over LDAP without a DC restart.
	return r.LDB.SchemaUpdateNow(ctx)
}
