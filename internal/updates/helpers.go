package updates

import (
	"crypto/rand"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// wsCollapse matches a newline plus the following indentation.
var wsCollapse = regexp.MustCompile(`\n[ \t]*`)

// normalize collapses pretty-print whitespace (newline+indent) to a single space, matching what a real Windows update server
// emits. The Windows Update Agent rejects raw pretty-printed metadata at datastore write (0x80070057) because
// of stray whitespace inside the escaped <Xml> update fragments; a single space keeps the XML valid.
func normalize(s string) string {
	return strings.TrimSpace(wsCollapse.ReplaceAllString(s, " "))
}

// fill substitutes {name} placeholders then normalizes whitespace.
func fill(s string, kv map[string]string) string {
	for k, v := range kv {
		s = strings.ReplaceAll(s, "{"+k+"}", v)
	}
	return normalize(s)
}

func newUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ensureDeployable injects the server-side deployment property ExplicitlyDeployable into a leaf's core
// Properties if absent. The raw upstream metadata omits it; a real Windows update server adds it when it serves a deployable
// update, and the WUA will not surface an update that is not explicitly deployable.
func ensureDeployable(core string) string {
	if strings.Contains(core, "ExplicitlyDeployable") {
		return core
	}
	return strings.Replace(core, `<Properties `, `<Properties ExplicitlyDeployable="true" AutoSelectOnWebSites="false" `, 1)
}

// writeUpdateInfo appends one UpdateInfo (ID, Deployment, IsLeaf, Xml) to sb.
func writeUpdateInfo(sb *strings.Builder, rev, action, depID string, isLeaf bool, core string) {
	sb.WriteString(`<UpdateInfo><ID>` + rev + `</ID>`)
	sb.WriteString(`<Deployment><ID>` + depID + `</ID><Action>` + action + `</Action>`)
	sb.WriteString(`<IsAssigned>true</IsAssigned><LastChangeTime>2024-01-01</LastChangeTime>`)
	sb.WriteString(`<AutoSelect>0</AutoSelect><AutoDownload>0</AutoDownload>`)
	sb.WriteString(`<SupersedenceBehavior>0</SupersedenceBehavior><FlagBitmask>0</FlagBitmask></Deployment>`)
	sb.WriteString(`<IsLeaf>` + strconv.FormatBool(isLeaf) + `</IsLeaf>`)
	sb.WriteString(`<Xml>` + escapeXML(core) + `</Xml></UpdateInfo>`)
}

// escapeXML escapes a fragment so it can be embedded as the text of an <Xml> element.
func escapeXML(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch c {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		case '"':
			b.WriteString("&quot;")
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}
