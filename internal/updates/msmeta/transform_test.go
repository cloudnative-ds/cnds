package msmeta

import (
	"strings"
	"testing"
)

const sampleUpdateXML = `<?xml version="1.0" encoding="utf-8"?>
<Update xmlns="http://schemas.microsoft.com/msus/2002/12/Update"
        xmlns:b="http://schemas.microsoft.com/msus/2002/12/BaseApplicabilityRules"
        xmlns:d="http://schemas.microsoft.com/msus/2002/12/UpdateHandlers/WindowsDriver">
  <UpdateIdentity UpdateID="11111111-2222-3333-4444-555555555555" RevisionNumber="201"/>
  <Properties UpdateType="Software" ExplicitlyDeployable="true" CreationDate="2024-01-01" PublisherID="xyz" IsPublic="true" EulaID="e1" MsrcSeverity="Important"/>
  <Relationships><Prerequisites><UpdateIdentity UpdateID="aaaa"/></Prerequisites></Relationships>
  <ApplicabilityRules>
    <IsInstalled><b:WindowsVersion MajorVersion="10"/></IsInstalled>
    <Metadata><d.WindowsDriverMetaData><d.Inner>junk</d.Inner></d.WindowsDriverMetaData></Metadata>
  </ApplicabilityRules>
  <Files><File FileName="x.exe" Size="10"/></Files>
  <HandlerSpecificData><Install/></HandlerSpecificData>
  <LocalizedPropertiesCollection>
    <LocalizedProperties><Language>fr</Language><Title>FR titre</Title></LocalizedProperties>
    <LocalizedProperties><Language>en</Language><Title>EN title</Title></LocalizedProperties>
  </LocalizedPropertiesCollection>
</Update>`

func TestCoreFragment(t *testing.T) {
	core, err := CoreFragment(sampleUpdateXML)
	if err != nil {
		t.Fatal(err)
	}
	// Identity + Relationships + ApplicabilityRules present; Properties reduced to kept attrs only.
	for _, want := range []string{"<UpdateIdentity", "<Relationships>", "<ApplicabilityRules>", `UpdateType="Software"`, `ExplicitlyDeployable="true"`, `EulaID="e1"`} {
		if !strings.Contains(core, want) {
			t.Errorf("core missing %q\n%s", want, core)
		}
	}
	// Dropped Properties attributes must be gone.
	for _, bad := range []string{`CreationDate=`, `PublisherID=`, `IsPublic=`} {
		if strings.Contains(core, bad) {
			t.Errorf("core kept a dropped attr %q", bad)
		}
	}
	// Base-applicability namespace flattened to the literal b. prefix; no xmlns left.
	if !strings.Contains(core, "<b.WindowsVersion") {
		t.Errorf("core did not flatten base-applicability ns to b.\n%s", core)
	}
	if strings.Contains(core, "xmlns") {
		t.Errorf("core still carries xmlns declarations\n%s", core)
	}
	// Driver metadata node emptied (present but no inner junk).
	if strings.Contains(core, "junk") {
		t.Errorf("core did not empty d.WindowsDriverMetaData\n%s", core)
	}
	if !strings.Contains(core, "d.WindowsDriverMetaData") {
		t.Errorf("core dropped the driver metadata element entirely\n%s", core)
	}
	// Extended-only parts must not be in core.
	if strings.Contains(core, "<Files>") || strings.Contains(core, "HandlerSpecificData") {
		t.Errorf("core leaked extended-only sections\n%s", core)
	}
}

func TestExtendedFragment(t *testing.T) {
	ext, err := ExtendedFragment(sampleUpdateXML)
	if err != nil {
		t.Fatal(err)
	}
	// Kept: ExtendedProperties (renamed) with a non-dropped attr, plus Files + HandlerSpecificData.
	for _, want := range []string{"<ExtendedProperties", "<Files>", "<HandlerSpecificData>", `MsrcSeverity="Important"`} {
		if !strings.Contains(ext, want) {
			t.Errorf("extended missing %q\n%s", want, ext)
		}
	}
	// Dropped attrs gone; Properties renamed (no bare <Properties).
	for _, bad := range []string{`UpdateType=`, `ExplicitlyDeployable=`, `CreationDate=`, `PublisherID=`, "<Properties "} {
		if strings.Contains(ext, bad) {
			t.Errorf("extended kept %q (should be dropped/renamed)\n%s", bad, ext)
		}
	}
}

func TestLocalizedProperties(t *testing.T) {
	en, err := LocalizedProperties(sampleUpdateXML, "en")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(en, "EN title") || strings.Contains(en, "FR titre") {
		t.Errorf("localized(en) wrong: %s", en)
	}
	none, _ := LocalizedProperties(sampleUpdateXML, "de")
	if none != "" {
		t.Errorf("localized(de) should be empty, got %s", none)
	}
}
