package store

import "encoding/json"

// Approvals is the server's approval policy: which updates are offered to which client target group. It is a
// control-plane artifact (rendered by the operator from UpdateApproval resources into a ConfigMap mounted in
// the server pod), kept separate from the S3 update store (which carries the payloads/metadata that are merely
// *available*). Two air-gapped sites can serve the same mirror under different approval policies.
//
// Semantics are strict, like a real Windows update server: a client is offered only the updates approved for its target group.
// A group with no approvals is offered nothing. The special group "*" (ApprovalAllGroups) applies to every
// group, and the empty group name is the default ("Unassigned") group a client falls into without a GPO
// TargetGroup.
type Approvals struct {
	Version int                      `json:"version"`
	Groups  map[string]GroupApproval `json:"groups"` // target group name -> approved updates ("*" = all groups)
}

// GroupApproval is the set of updates approved for one target group, by KB number, update GUID, and/or
// classification name. The server resolves KBs to GUIDs and classifications to their member updates against
// its in-memory index at load time.
type GroupApproval struct {
	KBs   []string `json:"kbs,omitempty"`
	GUIDs []string `json:"guids,omitempty"`
	// Classifications auto-approves every software update that belongs to these Windows update classifications
	// (e.g. "Critical Updates", "Security Updates"), resolved by the server against the catalog's prerequisite
	// graph — so new updates in a classification are approved as they arrive, with no explicit KB list.
	Classifications []string `json:"classifications,omitempty"`
}

const (
	// ApprovalsFile is the mounted file name the server reads its approval policy from.
	ApprovalsFile = "approvals.json"
	// ApprovalAllGroups is the group key whose approvals apply to every target group.
	ApprovalAllGroups = "*"
)

// ClassificationGUIDs maps the standard Windows update classification names (lower-case) to their fixed
// protocol GUIDs. These GUIDs are hardcoded constants of the server-sync protocol; an update belongs to a
// classification when its prerequisites include the matching GUID (classifications are categories in the
// prerequisite graph). Shared by the mirror (selection) and the server (approval expansion).
var ClassificationGUIDs = map[string]string{
	"critical updates":   "e6cf1350-c01b-414d-a61f-263d14d133b4",
	"security updates":   "0fa1201d-4330-4fa8-8ae9-b877473b6441",
	"definition updates": "e0789628-ce08-4437-be74-2495b842f43b",
	"update rollups":     "28bc880e-0592-4cbf-8f95-c79b17911d5f",
	"service packs":      "68c5b0a3-d1a6-4553-ae49-01d3a7827828",
	"updates":            "cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83",
	"feature packs":      "b54e7d24-7add-428f-8b75-90a396fa584f",
	"tools":              "b4832bd8-e735-4761-8daf-37f882276dab",
	"drivers":            "ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0",
	"driver sets":        "77d35284-f5f3-4a06-bc0f-f4f4e1a0f8a2",
	"upgrades":           "3689bdc8-b205-4af4-8d4a-a63924c5e9d5",
	"applications":       "5c9376ab-8ce6-464a-b136-22113dd69801",
}

// Marshal renders the approvals as pretty JSON.
func (a *Approvals) Marshal() ([]byte, error) { return json.MarshalIndent(a, "", "  ") }

// UnmarshalApprovals parses an approvals.json.
func UnmarshalApprovals(b []byte) (*Approvals, error) {
	var a Approvals
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, err
	}
	if a.Groups == nil {
		a.Groups = map[string]GroupApproval{}
	}
	return &a, nil
}
