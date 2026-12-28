package directoryctl

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestRenderDrivesXML_DriveMapWithILT(t *testing.T) {
	prefs, err := ParsePreferences([]byte(`{
      "driveMaps": [
        {"action":"U","letter":"P","path":"\\\\files.corp.cnds.test\\projets","label":"Projets",
         "ilt":{"filters":[
            {"type":"Group","attrs":{"name":"CORP\\ingenieurs"}},
            {"type":"Os","or":true,"not":true,"attrs":{"version":"WIN8"}}
         ]}}
      ]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderDrivesXML("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}", prefs.DriveMaps)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	// Well-formed XML.
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"Drives"`
	})); err != nil {
		t.Fatalf("not well-formed XML: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<Drives clsid="{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}">`,
		`<Drive clsid="{935D1B74-9CB8-4e3c-9914-7DD559B7A417}"`,
		`name="P:"`,
		`action="U"`,
		`path="\\files.corp.cnds.test\projets"`,
		`letter="P"`,
		`label="Projets"`,
		`useLetter="1"`,
		`persistent="1"`,
		`thisDrive="NOCHANGE"`,
		`<Filters>`,
		`<FilterGroup bool="AND" not="0" name="CORP\ingenieurs"/>`,
		`<FilterOs bool="OR" not="1" version="WIN8"/>`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("rendered Drives.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
}

func TestRenderDrivesXML_Deterministic(t *testing.T) {
	model := []byte(`{"driveMaps":[{"action":"C","letter":"S","path":"\\\\fs\\s"}]}`)
	p1, _ := ParsePreferences(model)
	p2, _ := ParsePreferences(model)
	a, _ := RenderDrivesXML("{G}", p1.DriveMaps)
	b, _ := RenderDrivesXML("{G}", p2.DriveMaps)
	if string(a) != string(b) {
		t.Fatalf("render not deterministic:\n%s\n---\n%s", a, b)
	}
}

func TestRenderDrivesXML_RejectsBadAction(t *testing.T) {
	if _, err := RenderDrivesXML("{G}", []DriveMap{{Action: "X", Path: `\\fs\x`}}); err == nil {
		t.Fatal("expected error for invalid action")
	}
}

func TestParsePreferences_RejectsUnknownFilter(t *testing.T) {
	p, err := ParsePreferences([]byte(`{"driveMaps":[{"action":"U","letter":"P","path":"\\\\fs\\p","ilt":{"filters":[{"type":"Bogus"}]}}]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, err := RenderDrivesXML("{G}", p.DriveMaps); err == nil {
		t.Fatal("expected error for unknown ILT filter type")
	}
}

func TestDriveMapsUserExtension(t *testing.T) {
	got := DriveMapsUserExtension()
	want := "{5794DAFD-BE60-433f-88A2-1A31939AC01F}{2EA1A81B-48E5-45E9-8BB7-A6E3AC170006}"
	if got != want {
		t.Fatalf("CSE group = %q, want %q", got, want)
	}
}

func TestRenderGroupsXML_AddDomainGroupToLocalAdmins(t *testing.T) {
	prefs, err := ParsePreferences([]byte(`{
      "localGroups": [
        {"action":"U","groupName":"Administrators (built-in)","groupSid":"S-1-5-32-544",
         "members":[{"name":"CORP\\ingenieurs","action":"ADD"}],
         "ilt":{"filters":[{"type":"Computer","attrs":{"name":"WS-*","type":"NETBIOS"}}]}}
      ]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderGroupsXML("{G}", prefs.LocalGroups)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"Groups"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">`,
		`<Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}"`,
		`groupName="Administrators (built-in)"`,
		`groupSid="S-1-5-32-544"`,
		`<Members>`,
		`<Member name="CORP\ingenieurs" action="ADD"/>`,
		`<FilterComputer bool="AND" not="0" name="WS-*" type="NETBIOS"/>`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Groups.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
}

func TestRenderPreferences_ClassRouting(t *testing.T) {
	prefs, _ := ParsePreferences([]byte(`{
      "driveMaps":[{"action":"U","letter":"P","path":"\\\\fs\\p"}],
      "localGroups":[{"action":"U","groupName":"Administrators (built-in)","members":[{"name":"CORP\\a"}]}]}`))
	rendered, err := RenderPreferences("{G}", prefs)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if len(rendered) != 2 {
		t.Fatalf("want 2 rendered prefs, got %d", len(rendered))
	}
	byPath := map[string]RenderedPreference{}
	for _, r := range rendered {
		byPath[r.RelPath] = r
	}
	d, ok := byPath["User/Preferences/Drives/Drives.xml"]
	if !ok || d.Class != "user" || d.CSEAttr != "gPCUserExtensionNames" || d.CSEGUID != "{5794DAFD-BE60-433f-88A2-1A31939AC01F}" {
		t.Errorf("drive maps routing wrong: %+v", d)
	}
	g, ok := byPath["Machine/Preferences/Groups/Groups.xml"]
	if !ok || g.Class != "machine" || g.CSEAttr != "gPCMachineExtensionNames" || g.CSEGUID != "{17D89FEC-5C44-4972-B12D-241CAEF74509}" {
		t.Errorf("local groups routing wrong: %+v", g)
	}
}

func TestRenderRegistryXML_ValueWithILT(t *testing.T) {
	prefs, err := ParsePreferences([]byte(`{
      "registry":[
        {"action":"U","hive":"HKLM","key":"SOFTWARE\\CNDS","name":"Ring","type":"REG_DWORD","value":"00000001",
         "ilt":{"filters":[{"type":"Group","attrs":{"name":"CORP\\ingenieurs","sid":"S-1-5-21-1-1-1-1105"}}]}}
      ]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderRegistryXML("{G}", prefs.RegistryItems)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"RegistrySettings"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">`,
		`<Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}"`,
		`hive="HKEY_LOCAL_MACHINE"`,
		`key="SOFTWARE\CNDS"`,
		`name="Ring"`,
		`type="REG_DWORD"`,
		`value="00000001"`,
		`<FilterGroup bool="AND" not="0" name="CORP\ingenieurs" sid="S-1-5-21-1-1-1-1105"/>`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Registry.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
}

func TestRenderRegistryXML_RejectsBadHiveAndType(t *testing.T) {
	if _, err := RenderRegistryXML("{G}", []RegistryItem{{Key: "X", Hive: "BOGUS"}}); err == nil {
		t.Error("expected error for invalid hive")
	}
	if _, err := RenderRegistryXML("{G}", []RegistryItem{{Key: "X", Type: "REG_WAT"}}); err == nil {
		t.Error("expected error for invalid type")
	}
	if _, err := RenderRegistryXML("{G}", []RegistryItem{{Name: "x"}}); err == nil {
		t.Error("expected error for missing key")
	}
}

func TestRenderShortcutsXML_Desktop(t *testing.T) {
	prefs, err := ParsePreferences([]byte(`{
      "shortcuts":[
        {"action":"C","shortcutPath":"%DesktopDir%\\Intranet","targetType":"URL","targetPath":"https://intra.corp.cnds.test"}
      ]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderShortcutsXML("{G}", prefs.Shortcuts)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"Shortcuts"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<Shortcuts clsid="{872ECB34-B2EC-401b-A585-D32574AA90EE}">`,
		`<Shortcut clsid="{4F2F7C55-2790-433e-8127-0739D1CFA327}"`,
		`name="Intranet"`,
		`action="C"`,
		`shortcutPath="%DesktopDir%\Intranet"`,
		`targetType="URL"`,
		`targetPath="https://intra.corp.cnds.test"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Shortcuts.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
}

func TestRenderServicesXML_NoCPassword(t *testing.T) {
	prefs, err := ParsePreferences([]byte(`{
      "services":[
        {"serviceName":"Spooler","serviceAction":"STOP","startupType":"DISABLED"}
      ]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderServicesXML("{G}", prefs.Services)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"NTServices"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<NTServices clsid="{2CFB484A-4E96-4b5d-A0B6-093D2F91E6AE}">`,
		`<NTService clsid="{AB6F0B67-341F-4e51-92F9-005FBFBA1A43}"`,
		`serviceName="Spooler"`,
		`serviceAction="STOP"`,
		`startupType="DISABLED"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Services.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
	if strings.Contains(strings.ToLower(s), "cpassword") {
		t.Error("Services.xml must never emit cPassword (MS14-025)")
	}
}

func TestRenderPreferences_RegistryScopeSplit(t *testing.T) {
	prefs, _ := ParsePreferences([]byte(`{
      "registry":[
        {"scope":"machine","hive":"HKLM","key":"SOFTWARE\\A","name":"x","type":"REG_SZ","value":"1"},
        {"scope":"user","hive":"HKCU","key":"SOFTWARE\\B","name":"y","type":"REG_SZ","value":"2"}
      ],
      "services":[{"serviceName":"Spooler","serviceAction":"NOCHANGE"}]}`))
	rendered, err := RenderPreferences("{G}", prefs)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	byPath := map[string]RenderedPreference{}
	for _, r := range rendered {
		byPath[r.RelPath] = r
	}
	m, ok := byPath["Machine/Preferences/Registry/Registry.xml"]
	if !ok || m.Class != "machine" || m.CSEAttr != "gPCMachineExtensionNames" {
		t.Errorf("machine registry routing wrong: %+v", m)
	}
	u, ok := byPath["User/Preferences/Registry/Registry.xml"]
	if !ok || u.Class != "user" || u.CSEAttr != "gPCUserExtensionNames" {
		t.Errorf("user registry routing wrong: %+v", u)
	}
	// Each scope's file holds only its own key.
	if strings.Contains(string(m.Content), `key="SOFTWARE\B"`) || !strings.Contains(string(m.Content), `key="SOFTWARE\A"`) {
		t.Errorf("machine registry file has wrong keys:\n%s", m.Content)
	}
	sv, ok := byPath["Machine/Preferences/Services/Services.xml"]
	if !ok || sv.Class != "machine" || sv.CSEGUID != "{91FBB303-0CD5-4055-BF42-E512A681B325}" {
		t.Errorf("services routing wrong: %+v", sv)
	}
}

func TestRenderEnvironmentXML_UserVar(t *testing.T) {
	prefs, err := ParsePreferences([]byte(`{
      "environment":[{"scope":"user","action":"U","name":"CNDS_SITE","value":"PARIS"}]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderEnvironmentXML("{G}", prefs.EnvVars)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"EnvironmentVariables"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<EnvironmentVariables clsid="{BF141A63-327B-438a-B9BF-2C188F13B7AD}">`,
		`<EnvironmentVariable clsid="{78570023-8373-4a19-BA80-2F150738EA19}"`,
		`name="CNDS_SITE"`,
		`value="PARIS"`,
		`user="1"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("EnvironmentVariables.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
}

func TestRenderFilesXML_Copy(t *testing.T) {
	out, err := RenderFilesXML("{G}", []FileItem{{Action: "U", FromPath: `\\fs\pub\logo.png`, TargetPath: `C:\brand\logo.png`}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"Files"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<Files clsid="{215B2E53-57CE-475c-80FE-9EEC14635851}">`,
		`<File clsid="{50BE44C8-567A-4ed1-B1D0-9234FE1F38AF}"`,
		`name="logo.png"`,
		`fromPath="\\fs\pub\logo.png"`,
		`targetPath="C:\brand\logo.png"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Files.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
}

func TestRenderFoldersXML_ReadOnly(t *testing.T) {
	ro := true
	out, err := RenderFoldersXML("{G}", []FolderItem{{Action: "U", Path: `C:\corp`, ReadOnly: &ro}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"Folders"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<Folders clsid="{77CC39E7-3D16-4f8f-AF86-EC0BBEE2C861}">`,
		`<Folder clsid="{07DA02F5-F9CD-4397-A550-4AE21B6B4BD3}"`,
		`path="C:\corp"`,
		`readOnly="1"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Folders.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
	if _, err := RenderFoldersXML("{G}", []FolderItem{{Action: "C"}}); err == nil {
		t.Error("expected error for missing path")
	}
}

func TestRenderIniXML(t *testing.T) {
	out, err := RenderIniXML("{G}", []IniItem{{Action: "U", Path: `C:\app\app.ini`, Section: "MP3", Property: "ARTIST", Value: "ALLOWED"}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"IniFiles"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<IniFiles clsid="{694C651A-08F2-47fa-A427-34C4F62BA207}">`,
		`<Ini clsid="{EEFACE84-D3D8-4680-8D4B-BF103E759448}"`,
		`path="C:\app\app.ini"`,
		`section="MP3"`,
		`property="ARTIST"`,
		`value="ALLOWED"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("IniFiles.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
}

func TestRenderPrintersXML_AllKinds(t *testing.T) {
	def := true
	out, err := RenderPrintersXML("{G}", []Printer{
		{Kind: "shared", Action: "C", Path: `\\PRN\b35`, Default: &def},
		{Kind: "tcpip", Action: "C", IPAddress: "10.0.0.5", LocalName: "Lab", Protocol: "PROTOCOL_LPR_TYPE"},
		{Kind: "local", Action: "U", Path: "EpsonDM", Port: "LPT1:"},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"Printers"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<Printers clsid="{1F577D12-3D1B-471e-A1B7-060317597B9C}">`,
		`<SharedPrinter clsid="{9A5E9697-9095-436d-A0EE-4D128FDFBCE5}"`,
		`path="\\PRN\b35"`,
		`default="1"`,
		`<PortPrinter clsid="{C3A739D2-4A44-401e-9F9D-88E5E77DFB3E}"`,
		`ipAddress="10.0.0.5"`,
		`protocol="PROTOCOL_LPR_TYPE"`,
		`portNumber="515"`,
		`<LocalPrinter clsid="{F08996D5-568B-45f5-BB7A-D3FB1E370B0A}"`,
		`port="LPT1:"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Printers.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
	if strings.Contains(strings.ToLower(s), "cpassword") {
		t.Error("Printers.xml must never emit cPassword (MS14-025)")
	}
	if _, err := RenderPrintersXML("{G}", []Printer{{Kind: "bogus", Path: "x"}}); err == nil {
		t.Error("expected error for unknown printer kind")
	}
}

func TestRenderScheduledTasksXML_V2Default(t *testing.T) {
	imm := true
	out, err := RenderScheduledTasksXML("{G}", []ScheduledTask{
		{Immediate: &imm, Scope: "machine", Action: "C", Name: "cnds-bootstrap", AppName: `C:\Windows\System32\cmd.exe`, Args: "/c echo hi"},
		{Scope: "user", Action: "C", Name: "cnds-daily", AppName: `C:\scripts\run.bat`, Triggers: []TaskTrigger{{Type: "DAILY", StartHour: "9", Interval: "1"}}},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"ScheduledTasks"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<ImmediateTaskV2 clsid="{9756B581-76EC-4169-9AFC-0CA8D43ADB5F}"`,
		`runAs="NT AUTHORITY\System"`,
		`<RegistrationTrigger><Enabled>true</Enabled></RegistrationTrigger>`,
		`<Task version="1.3">`,
		`<Command>C:\Windows\System32\cmd.exe</Command>`,
		`<Arguments>/c echo hi</Arguments>`,
		`<TaskV2 clsid="{D8896631-B747-47a7-84A6-C155337F3BC8}"`,
		`<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>`,
		`<Command>C:\scripts\run.bat</Command>`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ScheduledTasks.xml (V2) missing %q\n--- got ---\n%s", want, s)
		}
	}
	if strings.Contains(strings.ToLower(s), "cpassword") {
		t.Error("ScheduledTasks.xml must never emit cPassword (MS14-025)")
	}
	if _, err := RenderScheduledTasksXML("{G}", []ScheduledTask{{Action: "C", Name: "x", AppName: "a", Triggers: []TaskTrigger{{Type: "BOGUS"}}}}); err == nil {
		t.Error("expected error for invalid trigger type")
	}
}

func TestRenderScheduledTasksXML_LegacyOptIn(t *testing.T) {
	imm, leg := true, true
	out, err := RenderScheduledTasksXML("{G}", []ScheduledTask{
		{Immediate: &imm, Legacy: &leg, Action: "C", Name: "old", AppName: "cmd.exe"},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(string(out), `<ImmediateTask clsid="{9F030D12-DDA3-4C26-8548-B7CE9151166A}"`) {
		t.Errorf("legacy opt-in should emit legacy ImmediateTask\n%s", out)
	}
}

func TestRenderNetworkSharesXML(t *testing.T) {
	out, err := RenderNetworkSharesXML("{G}", []NetworkShare{{Action: "U", Name: "projets", Path: `C:\shares\projets`, Comment: "Projets"}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"NetworkShareSettings"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<NetworkShareSettings clsid="{520870D8-A6E7-47e8-A8D8-E6A4E76EAEC2}">`,
		`<NetShare clsid="{2888C5E7-94FC-4739-90AA-2C1536D68BC0}"`,
		`name="projets"`,
		`path="C:\shares\projets"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("NetworkShares.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
}

func TestRenderDevicesXML(t *testing.T) {
	out, err := RenderDevicesXML("{G}", []Device{{DeviceAction: "DISABLE", DeviceClass: "USB Controllers", DeviceType: "Mass Storage"}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"Devices"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<Devices clsid="{4DD26924-3F32-47aa-BF33-36D51BD1E54E}">`,
		`<Device clsid="{2E1C95D0-85FB-403a-A57C-A508854FB7C8}"`,
		`deviceAction="DISABLE"`,
		`deviceClass="USB Controllers"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Devices.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
}

func TestRenderDataSourcesXML_WithAttributes(t *testing.T) {
	ud := true
	out, err := RenderDataSourcesXML("{G}", []DataSource{{Action: "C", DSN: "corp-sql", Driver: "SQL Server", Description: "Corp DB", UserDSN: &ud, Attributes: []NameValue{{Name: "Server", Value: "sql.corp.cnds.test"}}}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	if err := xml.Unmarshal(out, new(struct {
		XMLName xml.Name `xml:"DataSources"`
	})); err != nil {
		t.Fatalf("not well-formed: %v\n%s", err, s)
	}
	for _, want := range []string{
		`<DataSources clsid="{380F820F-F21B-41ac-A3CC-24D4F80F067B}">`,
		`<DataSource clsid="{5C209626-D820-4d69-8D50-1FACD6214488}"`,
		`dsn="corp-sql"`,
		`driver="SQL Server"`,
		`userDSN="1"`,
		`<Attributes>`,
		`<Attribute name="Server" value="sql.corp.cnds.test"/>`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("DataSources.xml missing %q\n--- got ---\n%s", want, s)
		}
	}
}

func TestRenderPreferences_ControlPanelRouting(t *testing.T) {
	prefs, err := ParsePreferences([]byte(`{
      "regionalOptions":[{"locale":"040c"}],
      "powerOptions":[{"kind":"plan","name":"Balanced","onAC":{"sleepAfterSeconds":"0"}}],
      "startMenu":[{"kind":"vista","showSearch":true}]
    }`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	rendered, err := RenderPreferences("{G}", prefs)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	byPath := map[string]RenderedPreference{}
	for _, r := range rendered {
		byPath[r.RelPath] = r
	}
	reg, ok := byPath["User/Preferences/RegionalOptions/RegionalOptions.xml"]
	if !ok || reg.CSEGUID != "{E5094040-C46C-4115-B030-04FB2E545B00}" {
		t.Fatalf("regional routing wrong: %+v", reg)
	}
	if !strings.Contains(string(reg.Content), `<Regional clsid="{BDBA23C2-DE02-434e-8D89-13E53CB6710B}">`) || !strings.Contains(string(reg.Content), `localeId="040c"`) {
		t.Errorf("RegionalOptions.xml missing outer/localeId:\n%s", reg.Content)
	}
	pw, ok := byPath["Machine/Preferences/PowerOptions/PowerOptions.xml"]
	if !ok || !strings.Contains(string(pw.Content), `<GlobalPowerOptionsV2 clsid="{2B130A62-fc14-4572-91C3-5435C6A0C3FC}"`) {
		t.Errorf("PowerOptions.xml wrong:\n%s", pw.Content)
	}
	sm, ok := byPath["User/Preferences/StartMenuTaskbar/StartMenuTaskbar.xml"]
	if !ok || !strings.Contains(string(sm.Content), `<StartMenuVista clsid="{8B03851A-1210-4621-80B6-C334A4F1C941}"`) {
		t.Errorf("StartMenu routing/element wrong: %+v", sm)
	}
}

// Guard: every RelPath that RenderPreferences emits for the Control Panel types must be in the SYSVOL
// allowlist, else the agent silently drops the file (as happened when Start Menu used StartMenu/ instead
// of StartMenuTaskbar/). Covers the five formerly-raw types + file associations.
func TestRenderPreferences_AllRelPathsAllowed(t *testing.T) {
	allowed := map[string]bool{}
	for _, p := range managedPreferencePaths {
		allowed[p] = true
	}
	prefs, err := ParsePreferences([]byte(`{
		"folderOptions":[{"kind":"vista","showHiddenFiles":true},{"kind":"xp","showSimpleFolderView":true}],
		"fileTypes":[{"fileExtension":".log","application":"Notepad","appProgID":"txtfile"}],
		"openWith":[{"fileExtension":".md","applicationPath":"C:\\x.exe"}],
		"regionalOptions":[{"locale":"040c"}],
		"networkOptions":[{"kind":"vpn","name":"v","serverAddress":"1.2.3.4"}],
		"powerOptions":[{"kind":"plan","name":"p","onAC":{"sleepAfterSeconds":"0"}}],
		"startMenu":[{"kind":"vista","showSearch":true}]
	}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	rendered, err := RenderPreferences("{G}", prefs)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if len(rendered) == 0 {
		t.Fatal("expected rendered preferences")
	}
	for _, r := range rendered {
		if !allowed[r.RelPath] {
			t.Errorf("RelPath %q is not in managedPreferencePaths allowlist (agent would drop it)", r.RelPath)
		}
	}
}
