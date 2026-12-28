package msmeta

import (
	"regexp"
	"strconv"
)

// Index parsing: a fast, allocation-light extraction of just the fields the catalog graph needs (identity,
// type, prerequisites, files) using regexes instead of a full etree DOM. The DOM parse (ParseUpdate) stays for
// the handful of updates whose core/extended fragments are actually served — DOM-parsing all ~4500 catalog
// documents (some with multi-MB CBS applicability rules) at startup was the ~30s cost; this cuts it to ~1s.

var (
	// Root identity: the UpdateIdentity that carries a RevisionNumber (prerequisite references do not).
	reRootIdentity = regexp.MustCompile(`<(?:\w+:)?UpdateIdentity\s+UpdateID="([0-9a-fA-F-]{36})"\s+RevisionNumber="(\d+)"`)
	reUpdateType   = regexp.MustCompile(`UpdateType="(\w+)"`)
	rePrereqBlock  = regexp.MustCompile(`(?s)<(?:\w+:)?Prerequisites>(.*?)</(?:\w+:)?Prerequisites>`)
	reAtLeastOne   = regexp.MustCompile(`(?s)<(?:\w+:)?AtLeastOne[^>]*>(.*?)</(?:\w+:)?AtLeastOne>`)
	reUpdateIDRef  = regexp.MustCompile(`UpdateID="([0-9a-fA-F-]{36})"`)
	reFilesBlock   = regexp.MustCompile(`(?s)<(?:\w+:)?Files>(.*?)</(?:\w+:)?Files>`)
	reFileSelf     = regexp.MustCompile(`<(?:\w+:)?File\s+([^>]*?)/>`)
	reAttr         = regexp.MustCompile(`(\w+)="([^"]*)"`)
	reSHA256       = regexp.MustCompile(`Algorithm="SHA256"[^>]*>([^<]+)<`)
)

// ParseUpdateIndex extracts identity, type, prerequisite edges and file info from a metadata document without
// building a DOM. metadataXML must already be UTF-8 (decode with DecodeMetadata first).
func ParseUpdateIndex(metadataXML string) (*Update, error) {
	u := &Update{RawXML: metadataXML}
	if m := reRootIdentity.FindStringSubmatch(metadataXML); m != nil {
		u.UpdateID = m[1]
		u.RevisionNumber, _ = strconv.Atoi(m[2])
	}
	if m := reUpdateType.FindStringSubmatch(metadataXML); m != nil {
		u.UpdateType = m[1]
	}

	if pb := rePrereqBlock.FindStringSubmatch(metadataXML); pb != nil {
		block := pb[1]
		// AtLeastOne groups first; collect their members and strip them so the remainder is simple prereqs.
		for _, g := range reAtLeastOne.FindAllStringSubmatch(block, -1) {
			refs := reUpdateIDRef.FindAllStringSubmatch(g[1], -1)
			grp := make([]string, 0, len(refs))
			for _, idm := range refs {
				grp = append(grp, idm[1])
			}
			if len(grp) > 0 {
				u.AtLeastOne = append(u.AtLeastOne, grp)
			}
		}
		simple := reAtLeastOne.ReplaceAllString(block, "")
		for _, idm := range reUpdateIDRef.FindAllStringSubmatch(simple, -1) {
			u.Prerequisites = append(u.Prerequisites, idm[1])
		}
	}

	if fb := reFilesBlock.FindStringSubmatch(metadataXML); fb != nil {
		for _, fm := range allFileElems(fb[1]) {
			attrs := parseAttrs(fm.attrs)
			file := File{
				Name:         attrs["FileName"],
				DigestSHA1:   attrs["Digest"],
				PatchingType: attrs["PatchingType"],
			}
			file.Size, _ = strconv.ParseInt(attrs["Size"], 10, 64)
			if s := reSHA256.FindStringSubmatch(fm.inner); s != nil {
				file.DigestSHA256 = s[1]
			}
			u.Files = append(u.Files, file)
		}
	}
	return u, nil
}

type fileMatch struct{ attrs, inner string }

// allFileElems returns each <File> in the Files block, whether self-closing (<File .../>) or with an inner
// <AdditionalDigest> child (<File ...>...</File>).
func allFileElems(filesBlock string) []fileMatch {
	self := reFileSelf.FindAllStringSubmatch(filesBlock, -1)
	out := make([]fileMatch, 0, len(self))
	// Self-closing files.
	for _, m := range self {
		out = append(out, fileMatch{attrs: m[1]})
	}
	// Files with children (capture attrs + inner up to </File>).
	reWithChild := regexp.MustCompile(`(?s)<(?:\w+:)?File\s+([^>]*[^/])>(.*?)</(?:\w+:)?File>`)
	for _, m := range reWithChild.FindAllStringSubmatch(filesBlock, -1) {
		out = append(out, fileMatch{attrs: m[1], inner: m[2]})
	}
	return out
}

func parseAttrs(s string) map[string]string {
	m := map[string]string{}
	for _, a := range reAttr.FindAllStringSubmatch(s, -1) {
		m[a[1]] = a[2]
	}
	return m
}
