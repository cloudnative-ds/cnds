package directoryctl

import (
	"strings"
	"testing"
)

// A built-in group given by its display token must carry its well-known SID, else the CSE silently no-ops.
func TestRenderGroupsXML_BuiltinGroupGetsWellKnownSID(t *testing.T) {
	model := []byte(`{"localGroups":[{"action":"U","groupName":"Administrators (built-in)","members":[{"name":"E2E\\alice","action":"ADD"}]}]}`)
	p, err := ParsePreferences(model)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderGroupsXML("{G}", p.LocalGroups)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if s := string(out); !contains(s, `groupSid="S-1-5-32-544"`) {
		t.Fatalf("expected well-known Administrators SID in output, got:\n%s", s)
	}
}

// ResolveSIDs fills ILT group-filter SIDs + local-group target/member SIDs from names (built-in groups via
// the well-known map, domain principals via the resolver), so name-only input works.
func TestResolveSIDs_FillsGroupFilterAndLocalGroup(t *testing.T) {
	model := []byte(`{"driveMaps":[{"action":"U","letter":"P","path":"\\\\fs\\p","ilt":{"filters":[{"type":"Group","attrs":{"name":"E2E\\Engineers"}}]}}],"localGroups":[{"action":"U","groupName":"Backup Operators (built-in)","members":[{"name":"E2E\\alice"}]}]}`)
	p, err := ParsePreferences(model)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	resolve := func(name string) string {
		switch {
		case contains(name, "Engineers"):
			return "S-1-5-21-1-2-3-1105"
		case contains(name, "alice"):
			return "S-1-5-21-1-2-3-1104"
		}
		return ""
	}
	ResolveSIDs(p, resolve)
	if got := p.DriveMaps[0].ILT.Filters[0].Attrs["sid"]; got != "S-1-5-21-1-2-3-1105" {
		t.Fatalf("ILT group filter sid = %q, want resolved domain group SID", got)
	}
	if got := p.LocalGroups[0].GroupSid; got != "S-1-5-32-551" {
		t.Fatalf("built-in group sid = %q, want well-known S-1-5-32-551", got)
	}
	if got := p.LocalGroups[0].Members[0].Sid; got != "S-1-5-21-1-2-3-1104" {
		t.Fatalf("member sid = %q, want resolved", got)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Typed Folder Options map friendly fields to the exact MS-GPPREF GlobalFolderOptionsVista attributes.
func TestRenderFolderOptionsXML_MapsFriendlyFieldsToAttributes(t *testing.T) {
	model := []byte(`{"folderOptions":[{"action":"U","showHiddenFiles":true,"showFileExtensions":true,"showProtectedOperatingSystemFiles":false,"typingInListView":"selectItem"}]}`)
	p, err := ParsePreferences(model)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderFolderOptionsXML("{G}", p.FolderOptions, p.FileTypes, p.OpenWith)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	for _, want := range []string{`hidden="SHOW"`, `hideFileExt="0"`, `showSuperHidden="0"`, `listViewTyping="SELECT"`, `GlobalFolderOptionsVista`} {
		if !contains(s, want) {
			t.Fatalf("missing %q in rendered XML:\n%s", want, s)
		}
	}
}

// Unknown attributes on the typed Folder Options are rejected (DisallowUnknownFields), unlike raw passthrough.
func TestParsePreferences_RejectsUnknownFolderOptionsField(t *testing.T) {
	if _, err := ParsePreferences([]byte(`{"folderOptions":[{"bogusAttr":"1"}]}`)); err == nil {
		t.Fatal("expected error for unknown folder options field")
	}
}

// Typed Regional Options map friendly fields to the exact MS-GPPREF RegionalOptions attributes.
func TestRenderRegionalOptionsXML_MapsFields(t *testing.T) {
	model := []byte(`{"regionalOptions":[{"action":"U","locale":"040c","decimalSymbol":",","shortDateFormat":"dd/MM/yyyy"}]}`)
	p, err := ParsePreferences(model)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderRegionalOptionsXML("{G}", p.RegionalOptions)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	for _, want := range []string{`<RegionalOptions`, `localeId="040c"`, `numDeciSymbol=","`, `dateShortFormat="dd/MM/yyyy"`} {
		if !contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
}

// Typed Network Options render VPN/DUN inner elements with the exact MS-GPPREF attributes.
func TestRenderNetworkOptionsXML_VPNAndDUN(t *testing.T) {
	model := []byte(`{"networkOptions":[
		{"kind":"vpn","name":"Corp VPN","serverAddress":"vpn.corp.example.org","serverAddressIsFQDN":true,"vpnStrategy":"VS_L2tpFirst","allowMSCHAPv2":true},
		{"kind":"dun","name":"Dialup","phoneNumber":"0102030405"}]}`)
	p, err := ParsePreferences(model)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderNetworkOptionsXML("{G}", p.NetworkOptions)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	for _, want := range []string{`<VPN`, `ipAddress="vpn.corp.example.org"`, `useDNS="1"`, `vpnStrategy="VS_L2tpFirst"`, `msChapV2="1"`, `<DUN`, `phoneNumber="0102030405"`} {
		if !contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
}

// An invalid vpnStrategy enum is rejected.
func TestRenderNetworkOptionsXML_RejectsBadStrategy(t *testing.T) {
	p, _ := ParsePreferences([]byte(`{"networkOptions":[{"kind":"vpn","name":"x","serverAddress":"1.2.3.4","vpnStrategy":"VS_Bogus"}]}`))
	if _, err := RenderNetworkOptionsXML("{G}", p.NetworkOptions); err == nil {
		t.Fatal("expected error for invalid vpnStrategy")
	}
}

// Typed Power Options render the 3 inner elements with the exact MS-GPPREF attributes + validated enums.
func TestRenderPowerOptionsXML_ThreeKinds(t *testing.T) {
	model := []byte(`{"powerOptions":[
		{"kind":"globalOptions","enableHibernation":true,"whenLidClosed":"HIBERNATE","whenPowerButtonPressed":"SHUTDOWN"},
		{"kind":"scheme","name":"Balanced","default":true,"monitorOffHoursAC":"0.25"},
		{"kind":"plan","name":"High perf","onAC":{"sleepAfterSeconds":"0","allowHybridSleep":true,"whenLidClosed":"DO_NOTHING","minProcessorStatePercent":"100"}}]}`)
	p, err := ParsePreferences(model)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderPowerOptionsXML("{G}", p.PowerOptions)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	for _, want := range []string{`<GlobalPowerOptions`, `enableHibernation="1"`, `closeLid="HIBERNATE"`, `pressPowerBtn="SHUTDOWN"`, `<PowerScheme`, `monitorAc="0.25"`, `<GlobalPowerOptionsV2`, `sleepAfterAC="0"`, `allowHybridSleepAC="ON"`, `lidCloseAC="DO_NOTHING"`, `procStateMinAC="100"`} {
		if !contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
}

// A plan action using the global STAND_BY (wrong enum for plans) is rejected.
func TestRenderPowerOptionsXML_RejectsBadPlanAction(t *testing.T) {
	p, _ := ParsePreferences([]byte(`{"powerOptions":[{"kind":"plan","name":"x","onAC":{"whenLidClosed":"STAND_BY"}}]}`))
	if _, err := RenderPowerOptionsXML("{G}", p.PowerOptions); err == nil {
		t.Fatal("expected error for invalid plan action STAND_BY (plans use SLEEP/SHUT_DOWN)")
	}
}

// Typed Start Menu renders the Vista inner element with bools, LINK/MENU/HIDE and minMFU.
func TestRenderStartMenuXML_VistaAttrs(t *testing.T) {
	model := []byte(`{"startMenu":[{"kind":"vista","minMFU":6,"largeMFUIcons":true,"showControlPanel":"LINK","showMyMusic":"MENU","showNetPlaces":false,"searchFiles":"USER","systemAdmin":"ALLSTART"}]}`)
	p, err := ParsePreferences(model)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderStartMenuXML("{G}", p.StartMenu)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	for _, want := range []string{`<StartMenuVista`, `minMFU="6"`, `largeMFUIcons="1"`, `showControlPanel="LINK"`, `showMyMusic="MENU"`, `showNetPlaces="0"`, `searchFiles="USER"`, `systemAdmin="ALLSTART"`} {
		if !contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
}

// xp kind renders the classic StartMenu inner element; invalid LINK/MENU/HIDE and minMFU are rejected.
func TestRenderStartMenuXML_XpAndValidation(t *testing.T) {
	p, _ := ParsePreferences([]byte(`{"startMenu":[{"kind":"xp","cSmallIcons":true}]}`))
	out, _ := RenderStartMenuXML("{G}", p.StartMenu)
	if !contains(string(out), `<StartMenu `) || contains(string(out), "StartMenuVista") {
		t.Fatalf("expected classic StartMenu element, got:\n%s", out)
	}
	p2, _ := ParsePreferences([]byte(`{"startMenu":[{"showMyDocs":"SHOW"}]}`))
	if _, err := RenderStartMenuXML("{G}", p2.StartMenu); err == nil {
		t.Fatal("expected error for invalid LINK/MENU/HIDE value")
	}
	p3, _ := ParsePreferences([]byte(`{"startMenu":[{"minMFU":99}]}`))
	if _, err := RenderStartMenuXML("{G}", p3.StartMenu); err == nil {
		t.Fatal("expected error for minMFU out of range")
	}
}

// Folder Options file associations (FileType, OpenWith) and the classic XP variant render into one file.
func TestRenderFolderOptionsXML_AssociationsAndXp(t *testing.T) {
	model := []byte(`{
		"folderOptions":[{"kind":"xp","showSimpleFolderView":true,"useSimpleFileSharing":false,"showHiddenFiles":true}],
		"fileTypes":[{"fileExtension":".log","application":"Notepad","appProgID":"txtfile","alwaysShowExtension":true}],
		"openWith":[{"fileExtension":".md","applicationPath":"C:\\Windows\\System32\\notepad.exe","default":true}]}`)
	p, err := ParsePreferences(model)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderFolderOptionsXML("{G}", p.FolderOptions, p.FileTypes, p.OpenWith)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	for _, want := range []string{
		`<GlobalFolderOptions clsid="{E7632293-E3FC-4fee-9CD3-584C95D8D2A0}"`, `friendlyTree="1"`, `forceGuest="0"`, `hidden="SHOW"`,
		`<FileType clsid="{580C4D3B-7A89-44d0-92D2-C105702C7BD0}"`, `fileExt=".log"`, `appProgID="txtfile"`, `alwaysShow="1"`,
		`<OpenWith clsid="{100B9C09-906A-4f5a-9C41-1BD98B6CA022}"`, `fileExtension=".md"`, `applicationPath="C:\Windows\System32\notepad.exe"`, `default="1"`,
	} {
		if !contains(s, want) {
			t.Fatalf("missing %q in:\n%s", want, s)
		}
	}
}

// Required file-association fields are enforced.
func TestRenderFolderOptionsXML_RequiredAssocFields(t *testing.T) {
	p, _ := ParsePreferences([]byte(`{"fileTypes":[{"fileExtension":".x","application":"App"}]}`))
	if _, err := RenderFolderOptionsXML("{G}", p.FolderOptions, p.FileTypes, p.OpenWith); err == nil {
		t.Fatal("expected error: appProgID required")
	}
}

// Report-required attributes are always emitted even when the optional fields are unset: the GPMC Settings
// report crashes (NullReferenceException) without user (VPN/DUN) or nameGuid/default (power plan).
func TestRenderPreferences_ReportRequiredAttrs(t *testing.T) {
	p, err := ParsePreferences([]byte(`{
		"networkOptions":[{"kind":"vpn","name":"v","serverAddress":"1.2.3.4"},{"kind":"dun","name":"d","phoneNumber":"123"}],
		"powerOptions":[{"kind":"plan","name":"MyPlan","onAC":{"sleepAfterSeconds":"0"}}]
	}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	net, err := RenderNetworkOptionsXML("{G}", p.NetworkOptions)
	if err != nil {
		t.Fatalf("net: %v", err)
	}
	if n := strings.Count(string(net), `user="`); n != 2 {
		t.Fatalf("expected user= on both VPN and DUN, got %d:\n%s", n, net)
	}
	pw, err := RenderPowerOptionsXML("{G}", p.PowerOptions)
	if err != nil {
		t.Fatalf("pow: %v", err)
	}
	for _, want := range []string{`nameGuid="{`, `default="0"`} {
		if !contains(string(pw), want) {
			t.Fatalf("power plan missing report-required %q:\n%s", want, pw)
		}
	}
}

// A power plan is a complete snapshot: even when the user sets a few fields on one side, the agent emits
// every setting for both AC and DC (defaults otherwise) — a partial plan crashes the GPMC report.
func TestRenderPowerOptionsXML_PlanIsCompleteSnapshot(t *testing.T) {
	p, err := ParsePreferences([]byte(`{"powerOptions":[{"kind":"plan","name":"P","onAC":{"sleepAfterSeconds":"0"}}]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderPowerOptionsXML("{G}", p.PowerOptions)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	// user value preserved + its DC pair defaulted + an entirely-unset setting present on both sides
	for _, want := range []string{
		`sleepAfterAC="0"`, `sleepAfterDC="0"`,
		`requireWakePwdAC="YES"`, `requireWakePwdDC="YES"`,
		`critBatteryLvlAC="5"`, `critBatteryLvlDC="5"`,
		`lidCloseAC="DO_NOTHING"`, `lidCloseDC="DO_NOTHING"`,
	} {
		if !contains(s, want) {
			t.Fatalf("power plan snapshot missing %q:\n%s", want, s)
		}
	}
}

// The shared Common tab maps to inner-element attributes (removePolicy, userContext, desc, bypassErrors)
// and, for applyOnce, a FilterRunOnce — across both the generic (prefItem) and direct-render paths.
func TestRenderPreferences_CommonTab(t *testing.T) {
	p, err := ParsePreferences([]byte(`{
		"driveMaps":[{"letter":"P","path":"\\\\fs\\s","common":{"removeWhenNoLongerApplied":true,"description":"note","applyOnce":true}}],
		"registry":[{"hive":"HKLM","key":"S\\C","name":"R","type":"REG_SZ","value":"x","common":{"stopProcessingOnError":true,"runInUserContext":true}}]
	}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	rendered, err := RenderPreferences("{G}", p)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	all := ""
	for _, r := range rendered {
		all += string(r.Content)
	}
	// direct-render Drive: removePolicy + desc + FilterRunOnce
	for _, want := range []string{`removePolicy="1"`, `desc="note"`, `<FilterRunOnce`} {
		if !strings.Contains(all, want) {
			t.Fatalf("Drives Common missing %q", want)
		}
	}
	// generic Registry: stop-on-error => bypassErrors="0", userContext="1"
	for _, want := range []string{`bypassErrors="0"`, `userContext="1"`} {
		if !strings.Contains(all, want) {
			t.Fatalf("Registry Common missing %q", want)
		}
	}
}

// Backlog gaps on existing types: folder archive defaults to 1, folder delete options, network-share user
// limit modes + action modifiers, registry default (unnamed) value.
func TestRenderPreferences_ExistingTypeGaps(t *testing.T) {
	// archive default = 1 when unset
	fx, _ := ParsePreferences([]byte(`{"folders":[{"path":"C:\\x","action":"U"}]}`))
	out, err := RenderFoldersXML("{G}", fx.Folders)
	if err != nil || !contains(string(out), `archive="1"`) {
		t.Fatalf("folder archive should default 1: %v\n%s", err, out)
	}
	// folder delete options
	fd, _ := ParsePreferences([]byte(`{"folders":[{"path":"C:\\x","action":"D","deleteThisFolder":true,"deleteAllFiles":true,"ignoreDeleteErrors":true}]}`))
	out, _ = RenderFoldersXML("{G}", fd.Folders)
	for _, w := range []string{`deleteFolder="1"`, `deleteFiles="1"`, `deleteIgnoreErrors="1"`} {
		if !contains(string(out), w) {
			t.Fatalf("folder delete missing %q:\n%s", w, out)
		}
	}
	// network share: limit mode + modifiers
	ns, _ := ParsePreferences([]byte(`{"networkShares":[{"name":"S","path":"C:\\d","userLimitMode":"limit","maxUsers":"5","updateAllAdminDriveShares":true}]}`))
	out, err = RenderNetworkSharesXML("{G}", ns.NetworkShares)
	if err != nil {
		t.Fatalf("share: %v", err)
	}
	for _, w := range []string{`limitUsers="SET_LIMIT"`, `userLimit="5"`, `allAdminDrive="1"`} {
		if !contains(string(out), w) {
			t.Fatalf("share missing %q:\n%s", w, out)
		}
	}
	// noChange mode
	ns2, _ := ParsePreferences([]byte(`{"networkShares":[{"name":"S","path":"C:\\d","userLimitMode":"noChange"}]}`))
	out, _ = RenderNetworkSharesXML("{G}", ns2.NetworkShares)
	if !contains(string(out), `limitUsers="NO_CHANGE"`) {
		t.Fatalf("share noChange:\n%s", out)
	}
	// SET_LIMIT without maxUsers rejected
	nsBad, _ := ParsePreferences([]byte(`{"networkShares":[{"name":"S","path":"C:\\d","userLimitMode":"limit"}]}`))
	if _, err := RenderNetworkSharesXML("{G}", nsBad.NetworkShares); err == nil {
		t.Fatal("expected error: maxUsers required for limit mode")
	}
	// registry default (unnamed) value
	rg, _ := ParsePreferences([]byte(`{"registry":[{"hive":"HKLM","key":"S\\C","setDefaultValue":true,"type":"REG_SZ","value":"d"}]}`))
	out, err = RenderRegistryXML("{G}", rg.RegistryItems)
	if err != nil || !contains(string(out), `default="1"`) {
		t.Fatalf("registry default value: %v\n%s", err, out)
	}
}

// Service recovery (failure actions) tab.
func TestRenderServicesXML_Recovery(t *testing.T) {
	p, err := ParsePreferences([]byte(`{"services":[{"serviceName":"W32Time","firstFailure":"RESTART","secondFailure":"restart","thirdFailure":"NOACTION","restartServiceDelay":"60","failureProgram":"C:\\r.exe"}]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderServicesXML("{G}", p.Services)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, w := range []string{`firstFailure="RESTART"`, `secondFailure="RESTART"`, `thirdFailure="NOACTION"`, `restartServiceDelay="60"`, `program="C:\r.exe"`} {
		if !contains(string(out), w) {
			t.Fatalf("recovery missing %q:\n%s", w, out)
		}
	}
	bad, _ := ParsePreferences([]byte(`{"services":[{"serviceName":"X","firstFailure":"REBOOT"}]}`))
	if _, err := RenderServicesXML("{G}", bad.Services); err == nil {
		t.Fatal("expected error for invalid failure action")
	}
}

// V2 Scheduled Task Settings tab (idle, power, execution limit, restart-on-failure).
func TestRenderScheduledTasksXML_V2Settings(t *testing.T) {
	p, err := ParsePreferences([]byte(`{"scheduledTasks":[{"name":"T","appName":"c.exe","settings":{"disallowStartIfOnBatteries":true,"wakeToRun":true,"runOnlyIfIdle":true,"idleDurationMinutes":"10","executionTimeLimitMinutes":"0","restartOnFailureCount":"3","restartOnFailureIntervalMinutes":"1"}}]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderScheduledTasksXML("{G}", p.ScheduledTasks)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	for _, w := range []string{
		`<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>`, `<WakeToRun>true</WakeToRun>`,
		`<RunOnlyIfIdle>true</RunOnlyIfIdle>`, `<Duration>PT10M</Duration>`,
		`<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`, `<RestartOnFailure>`, `<Count>3</Count>`, `<Interval>PT1M</Interval>`,
	} {
		if !contains(s, w) {
			t.Fatalf("task settings missing %q:\n%s", w, s)
		}
	}
	// default execution limit = PT72H when unset
	p2, _ := ParsePreferences([]byte(`{"scheduledTasks":[{"name":"T2","appName":"c.exe"}]}`))
	out2, _ := RenderScheduledTasksXML("{G}", p2.ScheduledTasks)
	if !contains(string(out2), `<ExecutionTimeLimit>PT72H</ExecutionTimeLimit>`) {
		t.Fatalf("default exec limit should be PT72H:\n%s", out2)
	}
}

// TCP/IP printer LPR + SNMP settings.
func TestRenderPrintersXML_LprSnmp(t *testing.T) {
	p, err := ParsePreferences([]byte(`{"printers":[{"kind":"tcpip","ipAddress":"10.0.0.9","protocol":"PROTOCOL_LPR_TYPE","lprQueue":"q1","doubleSpool":true,"snmpEnabled":true,"snmpCommunity":"public","snmpDevIndex":"1"}]}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := RenderPrintersXML("{G}", p.Printers)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	for _, w := range []string{`protocol="PROTOCOL_LPR_TYPE"`, `portNumber="515"`, `lprQueue="q1"`, `doubleSpool="1"`, `snmpEnabled="1"`, `snmpCommunity="public"`, `snmpDevIndex="1"`} {
		if !contains(string(out), w) {
			t.Fatalf("printer LPR/SNMP missing %q:\n%s", w, out)
		}
	}
}

// Environment variable kind (user/system) overridable independently of scope; File Type action details.
func TestRenderPreferences_EnvAndFileTypeActions(t *testing.T) {
	// machine scope but forced user variable
	ev, _ := ParsePreferences([]byte(`{"environment":[{"scope":"machine","name":"X","value":"1","asUserVariable":true}]}`))
	out, err := RenderEnvironmentXML("{G}", ev.EnvVars)
	if err != nil || !contains(string(out), `user="1"`) {
		t.Fatalf("env asUserVariable override: %v\n%s", err, out)
	}
	// file type action details
	ftp, _ := ParsePreferences([]byte(`{"fileTypes":[{"fileExtension":".foo","application":"App","appProgID":"App.Foo","hasActions":true,"actionName":"open","actionApplication":"C:\\a.exe","isDefaultAction":true}]}`))
	out, err = RenderFolderOptionsXML("{G}", ftp.FolderOptions, ftp.FileTypes, ftp.OpenWith)
	if err != nil {
		t.Fatalf("filetype: %v", err)
	}
	for _, w := range []string{`configActions="1"`, `name="open"`, `appUsed="C:\a.exe"`, `default="1"`} {
		if !contains(string(out), w) {
			t.Fatalf("filetype action missing %q:\n%s", w, out)
		}
	}
}

// Final GPME-batch gaps: task allowStartOnDemand configurable, shared printer deleteMaps (unmap local ports).
func TestRenderPreferences_FinalBatchGaps(t *testing.T) {
	tp, _ := ParsePreferences([]byte(`{"scheduledTasks":[{"name":"T","appName":"c.exe","settings":{"allowStartOnDemand":false}}]}`))
	out, err := RenderScheduledTasksXML("{G}", tp.ScheduledTasks)
	if err != nil || !contains(string(out), `<AllowStartOnDemand>false</AllowStartOnDemand>`) {
		t.Fatalf("allowStartOnDemand override: %v\n%s", err, out)
	}
	pp, _ := ParsePreferences([]byte(`{"printers":[{"kind":"shared","path":"\\\\srv\\p","unmapAllLocalPorts":true}]}`))
	out, err = RenderPrintersXML("{G}", pp.Printers)
	if err != nil || !contains(string(out), `deleteMaps="1"`) {
		t.Fatalf("printer deleteMaps: %v\n%s", err, out)
	}
}
