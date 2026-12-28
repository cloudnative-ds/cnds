package serversync

import (
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/cloudnative-ds/cnds/internal/updates/msmeta"
	"github.com/cloudnative-ds/cnds/internal/updates/store"
)

// Mirror pulls update metadata + content from the Microsoft upstream and drives a Sink (see MirrorToSink) that
// writes the store directly to its destination (S3 | OCI | local). The internet-zone half of the airgap pipeline.
type Mirror struct {
	client *Client
}

// NewMirror binds an authenticated client.
func NewMirror(c *Client) *Mirror { return &Mirror{client: c} }

// contentHTTP pulls update payloads from the Microsoft CDN (download.windowsupdate.com and friends), served over
// public TLS, so it uses the default roots (not the server-sync bundle).
var contentHTTP = &http.Client{Timeout: 30 * time.Minute}

// entryFromBlob parses one metadata blob into a catalog Entry (identity, type, title/KB, relationships, files).
func entryFromBlob(xmlBlob string) (store.Entry, error) {
	u, err := msmeta.ParseUpdate(xmlBlob)
	if err != nil {
		return store.Entry{}, err
	}
	e := store.Entry{
		GUID:            u.UpdateID,
		RevisionNumber:  u.RevisionNumber,
		Type:            u.UpdateType,
		Title:           u.Title,
		KB:              u.KB,
		Prerequisites:   u.Prerequisites,
		AtLeastOne:      u.AtLeastOne,
		BundledChildren: u.BundledUpdates,
		Supersedes:      u.Supersedes,
		Created:         u.Created,
	}
	for _, f := range u.Files {
		e.Files = append(e.Files, store.FileRef{Name: f.Name, DigestB64: f.DigestSHA1, Size: f.Size})
	}
	return e, nil
}

// computeSupersededBy inverts the Supersedes edges across the catalog: if A supersedes B (and B is present),
// B.SupersededBy gains A. Lets the server exclude superseded updates from what it offers.
func computeSupersededBy(entries []store.Entry) {
	byGUID := make(map[string]*store.Entry, len(entries))
	for i := range entries {
		entries[i].SupersededBy = nil
		byGUID[entries[i].GUID] = &entries[i]
	}
	for i := range entries {
		for _, old := range entries[i].Supersedes {
			if t := byGUID[old]; t != nil {
				t.SupersededBy = append(t.SupersededBy, entries[i].GUID)
			}
		}
	}
}

// knownClassifications are the standard Windows update classifications (name -> fixed protocol GUID). The map
// lives in the store package (shared with the server's approval expansion); the server-sync category list does
// not reliably carry every classification's localized title, so names resolve to these GUIDs directly.
var knownClassifications = store.ClassificationGUIDs

// resolveClassifications maps classification names to their well-known fixed GUIDs (falling back to a title
// match in the synced categories for anything non-standard).
func resolveClassifications(cats []store.Entry, names []string) []string {
	var guids []string
	for _, want := range names {
		w := strings.ToLower(strings.TrimSpace(want))
		if g, ok := knownClassifications[w]; ok {
			guids = append(guids, g)
			continue
		}
		if g := resolveSelection(cats, []string{want}); len(g) > 0 {
			guids = append(guids, g...)
		} else {
			log.Printf("mirror: WARNING classification %q is not a known classification and matched no category", want)
		}
	}
	return guids
}

// resolveSelection maps the requested product/classification titles to their category GUIDs, matching the
// category entries' titles case-insensitively (exact, else substring).
func resolveSelection(cats []store.Entry, titles []string) []string {
	var guids []string
	for _, want := range titles {
		w := strings.ToLower(strings.TrimSpace(want))
		var exact, sub string
		for i := range cats {
			t := strings.ToLower(cats[i].Title)
			if t == "" {
				continue
			}
			if t == w {
				exact = cats[i].GUID
				break
			}
			if sub == "" && strings.Contains(t, w) {
				sub = cats[i].GUID
			}
		}
		if exact != "" {
			guids = append(guids, exact)
		} else if sub != "" {
			guids = append(guids, sub)
		} else {
			log.Printf("mirror: WARNING selection %q matched no category", want)
		}
	}
	return guids
}
