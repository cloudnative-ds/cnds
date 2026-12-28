package msmeta

import (
	"regexp"
	"strconv"
)

var (
	reKBDigits = regexp.MustCompile(`\d+`)         // digits of a "KB5007205" identifier
	reKBParen  = regexp.MustCompile(`\(KB(\d+)\)`) // "(KB5007205)" in a title
)

// File is a payload file of an update: its name, digests and size, plus the serving URL (filled by the server).
type File struct {
	Name         string
	DigestSHA1   string // base64, as in the metadata (DigestAlgorithm="SHA1")
	DigestSHA256 string // base64, from AdditionalDigest Algorithm="SHA256"
	Size         int64
	PatchingType string
}

// Update is the parsed model of a Microsoft Update metadata document, enough to drive SyncUpdates offering:
// identity, revision, the prerequisite graph edges (simple + at-least-one groups), bundle relationships and
// files. The raw XML is kept so the fragment transformer can derive the core/extended fragments from it.
type Update struct {
	UpdateID       string
	RevisionNumber int
	UpdateType     string // "Software", "Category", "Detectoid", "Driver"…
	Title          string // localized (en) title from LocalizedProperties
	KB             string // KB article number (digits only), from the CBS package identifier or the title
	Prerequisites  []string
	AtLeastOne     [][]string // each group: the client must have at least one of these
	BundledUpdates []string   // updates this one bundles (it is their parent)
	Supersedes     []string   // updates this one supersedes (Relationships/SupersededUpdates)
	Created        string     // Properties/@CreationDate (publish date, e.g. "2024-01-01T00:00:00Z"); drives retention GC
	Files          []File
	RawXML         string
}

// IsLeaf reports whether the update has no updates depending on it is not knowable from a single document;
// a bundle parent (BundledUpdates non-empty) is not a leaf. The full leaf/non-leaf classification is done by
// the graph builder across the whole catalog.
func (u *Update) IsBundle() bool { return len(u.BundledUpdates) > 0 }

// ParseUpdate parses a full <Update> metadata document into an Update model (namespaces are flattened first,
// so prerequisite/bundle/file elements are addressed by local name).
func ParseUpdate(metadataXML string) (*Update, error) {
	root, err := parse(metadataXML) // parse() strips namespaces (b./m./d. + localname)
	if err != nil {
		return nil, err
	}
	u := &Update{RawXML: metadataXML}

	if id := root.SelectElement("UpdateIdentity"); id != nil {
		u.UpdateID = id.SelectAttrValue("UpdateID", "")
		u.RevisionNumber, _ = strconv.Atoi(id.SelectAttrValue("RevisionNumber", "0"))
	}
	if p := root.SelectElement("Properties"); p != nil {
		u.UpdateType = p.SelectAttrValue("UpdateType", "")
		u.Created = p.SelectAttrValue("CreationDate", "")
	}

	// Title: the en LocalizedProperties/Title (else the first one).
	if coll := root.SelectElement("LocalizedPropertiesCollection"); coll != nil {
		for _, lp := range coll.SelectElements("LocalizedProperties") {
			t := lp.SelectElement("Title")
			if t == nil {
				continue
			}
			u.Title = t.Text()
			if lang := lp.SelectElement("Language"); lang != nil && lang.Text() == "en" {
				break
			}
		}
	}

	// KB: prefer the CBS package identifier (e.g. package identifier="KB5007205"), else "(KB12345)" in the title.
	if pkg := root.FindElement(".//package[@identifier]"); pkg != nil {
		u.KB = reKBDigits.FindString(pkg.SelectAttrValue("identifier", ""))
	}
	if u.KB == "" {
		if m := reKBParen.FindStringSubmatch(u.Title); m != nil {
			u.KB = m[1]
		}
	}

	if rel := root.SelectElement("Relationships"); rel != nil {
		if pre := rel.SelectElement("Prerequisites"); pre != nil {
			for _, c := range pre.ChildElements() {
				switch c.Tag {
				case "UpdateIdentity":
					if v := c.SelectAttrValue("UpdateID", ""); v != "" {
						u.Prerequisites = append(u.Prerequisites, v)
					}
				case "AtLeastOne":
					var grp []string
					for _, g := range c.SelectElements("UpdateIdentity") {
						if v := g.SelectAttrValue("UpdateID", ""); v != "" {
							grp = append(grp, v)
						}
					}
					if len(grp) > 0 {
						u.AtLeastOne = append(u.AtLeastOne, grp)
					}
				}
			}
		}
		if bun := rel.SelectElement("BundledUpdates"); bun != nil {
			for _, g := range bun.SelectElements("UpdateIdentity") {
				if v := g.SelectAttrValue("UpdateID", ""); v != "" {
					u.BundledUpdates = append(u.BundledUpdates, v)
				}
			}
		}
		if sup := rel.SelectElement("SupersededUpdates"); sup != nil {
			for _, g := range sup.SelectElements("UpdateIdentity") {
				if v := g.SelectAttrValue("UpdateID", ""); v != "" {
					u.Supersedes = append(u.Supersedes, v)
				}
			}
		}
	}

	if files := root.SelectElement("Files"); files != nil {
		for _, f := range files.SelectElements("File") {
			file := File{
				Name:         f.SelectAttrValue("FileName", ""),
				DigestSHA1:   f.SelectAttrValue("Digest", ""),
				PatchingType: f.SelectAttrValue("PatchingType", ""),
			}
			file.Size, _ = strconv.ParseInt(f.SelectAttrValue("Size", "0"), 10, 64)
			for _, ad := range f.SelectElements("AdditionalDigest") {
				if ad.SelectAttrValue("Algorithm", "") == "SHA256" {
					file.DigestSHA256 = ad.Text()
				}
			}
			u.Files = append(u.Files, file)
		}
	}
	return u, nil
}
