package ocistore

import "encoding/json"

// The "updates-from-OCI-registry" artifact format (the standard we define). One update (KB) = one OCI artifact,
// tagged by its GUID. The manifest carries:
//   - config  : the structured update entry (our Entry), typed MediaTypeConfig
//   - layers  : [ the raw update metadata XML (MediaTypeMetadata), the payload .cab (MediaTypeContent) ]
//   - annotations : the IMMUTABLE, Microsoft-authored facts the server reads cheaply to build the catalog —
//     kb, title, revision, type, products, classifications, published, and `supersedes` (what
//     THIS update replaces). Evolving/derived facts (supersededBy, "is latest", approvals) are
//     NOT stored here; the server computes them across the current catalog. So the store is
//     append-only: a new month's CU is a new artifact, never a rewrite of old ones.
const (
	MediaTypeManifest = "application/vnd.oci.image.manifest.v1+json"
	ArtifactType      = "application/vnd.cnds.update.v1"
	MediaTypeConfig   = "application/vnd.cnds.update.config.v1+json"
	MediaTypeMetadata = "application/vnd.cnds.update.metadata.v1+xml"
	MediaTypeContent  = "application/vnd.microsoft.update.cab"

	// CatalogTag is the well-known tag of the single catalog artifact; MediaTypeCatalog types its config blob.
	// The server reads this one artifact to build its catalog in 2 round-trips instead of one GET per update.
	CatalogTag       = "_catalog"
	MediaTypeCatalog = "application/vnd.cnds.update.catalog.v1+json"

	AnnKB              = "cnds.dev/update.kb"
	AnnTitle           = "cnds.dev/update.title"
	AnnRevision        = "cnds.dev/update.revision"
	AnnType            = "cnds.dev/update.type"            // Software|Category|Detectoid|...
	AnnSupersedes      = "cnds.dev/update.supersedes"      // comma-separated GUIDs this update replaces (immutable)
	AnnPrerequisites   = "cnds.dev/update.prerequisites"   // comma-separated GUIDs
	AnnBundledChildren = "cnds.dev/update.bundledChildren" // comma-separated GUIDs
	AnnProducts        = "cnds.dev/update.products"
	AnnClassifications = "cnds.dev/update.classifications"
	AnnPublished       = "cnds.dev/update.published"
	AnnAtLeastOne      = "cnds.dev/update.atLeastOne" // JSON [][]string of at-least-one prerequisite groups
	AnnFilename        = "cnds.dev/update.filename"   // on a content layer: the payload file name
)

// Descriptor is an OCI content descriptor.
type Descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Manifest is an OCI image manifest (schema 2) carrying our artifactType + annotations.
type Manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType,omitempty"`
	Config        Descriptor        `json:"config"`
	Layers        []Descriptor      `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// NewManifest assembles a update manifest from already-pushed blob descriptors + annotations.
func NewManifest(config Descriptor, layers []Descriptor, annotations map[string]string) ([]byte, Manifest) {
	if layers == nil {
		layers = []Descriptor{} // OCI requires "layers" to be an array (empty ok), never null
	}
	m := Manifest{
		SchemaVersion: 2,
		MediaType:     MediaTypeManifest,
		ArtifactType:  ArtifactType,
		Config:        config,
		Layers:        layers,
		Annotations:   annotations,
	}
	b, _ := json.Marshal(m)
	return b, m
}

// ParseManifest decodes a manifest.
func ParseManifest(b []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// ContentLayer returns the payload (.cab) layer descriptor, if any.
func (m *Manifest) ContentLayer() *Descriptor {
	for i := range m.Layers {
		if m.Layers[i].MediaType == MediaTypeContent {
			return &m.Layers[i]
		}
	}
	return nil
}

// MetadataLayer returns the update-metadata layer descriptor, if any.
func (m *Manifest) MetadataLayer() *Descriptor {
	for i := range m.Layers {
		if m.Layers[i].MediaType == MediaTypeMetadata {
			return &m.Layers[i]
		}
	}
	return nil
}
