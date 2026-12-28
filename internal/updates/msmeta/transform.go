// Package msmeta turns a full Microsoft Update metadata document (<Update>…</Update>) into the XML fragments
// the Windows Update Agent expects over MS-WUSP: the "core" fragment (in SyncUpdates), the "extended" fragment
// and the localized-properties fragment (in GetExtendedUpdateInfo).
//
// The transformation rules are those of Microsoft's reference server (update-server-server-sync,
// UpdateXmlTransformer.cs, MIT, Copyright (c) Microsoft Corporation) — reimplemented here in idiomatic Go on
// a real DOM (beevik/etree) rather than ported line-for-line. See:
// https://learn.microsoft.com/openspecs/windows_protocols/ms-wusp/7b42ccc2-770b-4452-a0f8-e731474ad619
package msmeta

import (
	"fmt"
	"strings"

	"github.com/beevik/etree"
)

// The three applicability/handler namespaces the client expects flattened into literal "b."/"m."/"d." tag
// prefixes (not real XML namespaces). Every other namespace is dropped to the local name.
const (
	nsBaseApplicability = "http://schemas.microsoft.com/msus/2002/12/BaseApplicabilityRules"
	nsMsiApplicability  = "http://schemas.microsoft.com/msus/2002/12/MsiApplicabilityRules"
	nsWindowsDriver     = "http://schemas.microsoft.com/msus/2002/12/UpdateHandlers/WindowsDriver"
)

// coreKeepAttrs are the Properties attributes kept in the core fragment; everything else is dropped.
var coreKeepAttrs = map[string]bool{
	"UpdateType": true, "AutoSelectOnWebSites": true, "EulaID": true,
	"ExplicitlyDeployable": true, "OSUpgrade": true,
}

// extendedDropAttrs are the Properties attributes removed in the extended fragment; everything else is kept.
var extendedDropAttrs = map[string]bool{
	"UpdateType": true, "ExplicitlyDeployable": true, "AutoSelectOnWebSites": true, "EulaID": true,
	"PublicationState": true, "PublisherID": true, "CreationDate": true, "IsPublic": true,
	"LegacyName": true, "DetectoidType": true, "OSUpgrade": true, "PerUser": true,
}

func parse(metadataXML string) (*etree.Element, error) {
	doc := etree.NewDocument()
	// A leading BOM makes the reader choke; the stored metadata is often UTF-16+BOM decoded upstream.
	clean := strings.TrimPrefix(strings.TrimSpace(metadataXML), string(rune(0xFEFF)))
	if clean == "" {
		return nil, fmt.Errorf("empty metadata")
	}
	if err := doc.ReadFromString(clean); err != nil {
		return nil, err
	}
	root := doc.Root()
	if root == nil {
		return nil, fmt.Errorf("metadata has no root element")
	}
	stripNamespaces(root)
	return root, nil
}

// stripNamespaces flattens namespaces the way the client expects: the three known applicability/handler
// namespaces become literal "b."/"m."/"d." tag-name prefixes, any other namespace is dropped, and every
// xmlns declaration and namespaced attribute is reduced to a plain local-name attribute.
func stripNamespaces(root *etree.Element) {
	if root == nil {
		return
	}
	// Two passes: resolve every element's namespace URI FIRST (while the xmlns declarations are still in the
	// tree), then rename + strip. A single top-down pass would remove a parent's xmlns before a child's
	// NamespaceURI() could resolve against it, losing the b./m./d. prefix.
	type item struct {
		e   *etree.Element
		uri string
	}
	var items []item
	var collect func(e *etree.Element)
	collect = func(e *etree.Element) {
		items = append(items, item{e, e.NamespaceURI()})
		for _, c := range e.ChildElements() {
			collect(c)
		}
	}
	collect(root)

	for _, it := range items {
		e := it.e
		switch it.uri {
		case nsBaseApplicability:
			e.Tag = "b." + e.Tag
		case nsMsiApplicability:
			e.Tag = "m." + e.Tag
		case nsWindowsDriver:
			e.Tag = "d." + e.Tag
		}
		e.Space = ""
		kept := e.Attr[:0]
		for _, a := range e.Attr {
			if a.Space == "xmlns" || (a.Space == "" && a.Key == "xmlns") {
				continue // namespace declaration
			}
			kept = append(kept, etree.Attr{Key: a.Key, Value: a.Value}) // drop the prefix
		}
		e.Attr = kept
	}
}

// serialize renders a detached element (no XML declaration, no reformatting), or "" if nil.
func serialize(e *etree.Element) string {
	if e == nil {
		return ""
	}
	d := etree.NewDocument()
	d.SetRoot(e.Copy())
	s, err := d.WriteToString()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func filterAttrs(e *etree.Element, keep map[string]bool, drop bool) {
	if e == nil {
		return
	}
	kept := e.Attr[:0]
	for _, a := range e.Attr {
		in := keep[a.Key]
		if (drop && !in) || (!drop && in) {
			kept = append(kept, a)
		}
	}
	e.Attr = kept
}

// CoreFragment is sent in SyncUpdates: UpdateIdentity + Properties (reduced to coreKeepAttrs) + Relationships
// + ApplicabilityRules (with driver metadata nodes emptied).
func CoreFragment(metadataXML string) (string, error) {
	root, err := parse(metadataXML)
	if err != nil {
		return "", err
	}
	identity := root.SelectElement("UpdateIdentity")
	props := root.SelectElement("Properties")
	filterAttrs(props, coreKeepAttrs, false)
	rel := root.SelectElement("Relationships")
	appl := root.SelectElement("ApplicabilityRules")
	if appl != nil {
		for _, m := range appl.FindElements(".//d.WindowsDriverMetaData") {
			for _, child := range m.ChildElements() {
				m.RemoveChild(child)
			}
		}
	}
	return serialize(identity) + serialize(props) + serialize(rel) + serialize(appl), nil
}

// ExtendedFragment is sent in GetExtendedUpdateInfo: Properties renamed ExtendedProperties (minus
// extendedDropAttrs) + Files + HandlerSpecificData.
func ExtendedFragment(metadataXML string) (string, error) {
	root, err := parse(metadataXML)
	if err != nil {
		return "", err
	}
	props := root.SelectElement("Properties")
	filterAttrs(props, extendedDropAttrs, true)
	if props != nil {
		props.Tag = "ExtendedProperties"
	}
	files := root.SelectElement("Files")
	handler := root.SelectElement("HandlerSpecificData")
	return serialize(props) + serialize(files) + serialize(handler), nil
}

// LocalizedProperties returns the first LocalizedProperties block whose Language is in languages, or "".
func LocalizedProperties(metadataXML string, languages ...string) (string, error) {
	root, err := parse(metadataXML)
	if err != nil {
		return "", err
	}
	want := map[string]bool{}
	for _, l := range languages {
		want[l] = true
	}
	coll := root.SelectElement("LocalizedPropertiesCollection")
	if coll == nil {
		return "", nil
	}
	for _, lp := range coll.SelectElements("LocalizedProperties") {
		if lang := lp.SelectElement("Language"); lang != nil && want[lang.Text()] {
			return serialize(lp), nil
		}
	}
	return "", nil
}
