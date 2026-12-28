package msmeta

import "testing"

const realishUpdateXML = `<upd:Update xmlns:upd="http://schemas.microsoft.com/msus/2002/12/Update">
  <upd:UpdateIdentity UpdateID="2983ebc6-e41c-4274-96cb-0f4467536374" RevisionNumber="200"/>
  <upd:Properties UpdateType="Software" Handler="http://schemas.microsoft.com/msus/2002/12/UpdateHandlers/Cbs"/>
  <upd:Relationships>
    <upd:Prerequisites>
      <upd:UpdateIdentity UpdateID="59653007-e2e9-4f71-8525-2ff588527978"/>
      <upd:UpdateIdentity UpdateID="04259680-2dca-4c9d-b2e0-5d3e2d37e7c5"/>
      <upd:AtLeastOne><upd:UpdateIdentity UpdateID="71718f13-7324-4b0f-8f9e-2ca9dc978e53"/></upd:AtLeastOne>
    </upd:Prerequisites>
  </upd:Relationships>
  <upd:Files>
    <upd:File Digest="MUwaBKLisOq0JxmRhMSPDwB6bbU=" DigestAlgorithm="SHA1" FileName="Windows10.0-KB5027225-x64.cab" Size="327837629" PatchingType="SelfContained">
      <upd:AdditionalDigest Algorithm="SHA256">Bb4aUPhSeJ9xxRoTwMLa/bUyAraW6OJBLPQPYgKZyxs=</upd:AdditionalDigest>
    </upd:File>
  </upd:Files>
</upd:Update>`

func TestParseUpdate(t *testing.T) {
	u, err := ParseUpdate(realishUpdateXML)
	if err != nil {
		t.Fatal(err)
	}
	if u.UpdateID != "2983ebc6-e41c-4274-96cb-0f4467536374" || u.RevisionNumber != 200 {
		t.Errorf("identity wrong: %s rev %d", u.UpdateID, u.RevisionNumber)
	}
	if u.UpdateType != "Software" {
		t.Errorf("type = %q", u.UpdateType)
	}
	if len(u.Prerequisites) != 2 {
		t.Errorf("want 2 simple prereqs, got %v", u.Prerequisites)
	}
	if len(u.AtLeastOne) != 1 || len(u.AtLeastOne[0]) != 1 || u.AtLeastOne[0][0] != "71718f13-7324-4b0f-8f9e-2ca9dc978e53" {
		t.Errorf("atLeastOne wrong: %v", u.AtLeastOne)
	}
	if len(u.Files) != 1 {
		t.Fatalf("want 1 file, got %d", len(u.Files))
	}
	f := u.Files[0]
	if f.Name != "Windows10.0-KB5027225-x64.cab" || f.Size != 327837629 ||
		f.DigestSHA1 != "MUwaBKLisOq0JxmRhMSPDwB6bbU=" || f.DigestSHA256 != "Bb4aUPhSeJ9xxRoTwMLa/bUyAraW6OJBLPQPYgKZyxs=" {
		t.Errorf("file wrong: %+v", f)
	}
}
