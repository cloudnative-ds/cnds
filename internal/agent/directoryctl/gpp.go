package directoryctl

// Group Policy Preferences (GPP) authoring — faithful [MS-GPPREF] rendering done by the agent directly into
// SYSVOL (samba-tool cannot create Preferences). Increment 1: Drive Maps + full Item-Level
// Targeting (ILT). Other preference types reuse this engine (one renderer each; the ILT <Filters> model is
// shared by every type).
//
// Storage: the CR references a ConfigMap holding the compact JSON model below; the agent renders the verbose
// per-type XML into <gpo>/User/Preferences/<type>/<type>.xml and registers the type's Client-Side Extension
// GUID in gPCUserExtensionNames so Windows actually processes it.

import (
	"crypto/sha1"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// GPP Client-Side Extension GUIDs (gPC{Machine,User}ExtensionNames), verbatim from [MS-GPPREF] §2.2.1.1.
// Each entry is [{CSE GUID}{tool-extension GUID}]. Drive Maps is user-scope only.
const (
	driveMapsCSEGUID  = "{5794DAFD-BE60-433f-88A2-1A31939AC01F}"
	driveMapsToolGUID = "{2EA1A81B-48E5-45E9-8BB7-A6E3AC170006}"
	// Element CLSIDs, [MS-GPPREF] §2.2.1.2 (Outer/Inner element names and CLSIDs).
	drivesOuterCLSID = "{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}"
	driveInnerCLSID  = "{935D1B74-9CB8-4e3c-9914-7DD559B7A417}"
	// Local Users and Groups ([MS-GPPREF] §2.2.1.11). Machine-scope here (local group membership — e.g. a
	// domain group into local Administrators). CSE GUID + tool from §2.2.1.1.
	localGroupsCSEGUID  = "{17D89FEC-5C44-4972-B12D-241CAEF74509}"
	localGroupsToolGUID = "{79F92669-4224-476c-9C5C-6EFB4D87DF4A}"
	groupsOuterCLSID    = "{3125E937-EB16-4b4c-9934-544FC6D24D26}"
	groupInnerCLSID     = "{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}"
	// Registry ([MS-GPPREF] §2.2.1.17). Machine- or user-scope, decided per item by Scope.
	registryCSEGUID    = "{B087BE9D-ED37-454f-AF9C-04291E351182}"
	registryToolGUID   = "{BEE07A6A-EC9F-4659-B8C9-0B1937907C83}"
	registryOuterCLSID = "{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}"
	registryInnerCLSID = "{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}"
	// Shortcuts ([MS-GPPREF] §2.2.1.20). Machine- or user-scope, decided per item by Scope.
	shortcutsCSEGUID    = "{C418DD9D-0D14-4efb-8FBF-CFE535C8FAC7}"
	shortcutsToolGUID   = "{CEFFA6E2-E3BD-421B-852C-6F6A79A59BC1}"
	shortcutsOuterCLSID = "{872ECB34-B2EC-401b-A585-D32574AA90EE}"
	shortcutsInnerCLSID = "{4F2F7C55-2790-433e-8127-0739D1CFA327}"
	// Services (NT Services, [MS-GPPREF] §2.2.1.19). Machine-scope only. Outer element is NTServices.
	servicesCSEGUID    = "{91FBB303-0CD5-4055-BF42-E512A681B325}"
	servicesToolGUID   = "{CC5746A9-9B74-4be5-AE2E-64379C86E0E4}"
	servicesOuterCLSID = "{2CFB484A-4E96-4b5d-A0B6-093D2F91E6AE}"
	servicesInnerCLSID = "{AB6F0B67-341F-4e51-92F9-005FBFBA1A43}"
	// Environment Variables ([MS-GPPREF] §2.2.1.6). Machine- or user-scope via Scope.
	envCSEGUID    = "{0E28E245-9368-4853-AD84-6DA3BA35BB75}"
	envToolGUID   = "{35141B6B-498A-4CC7-AD59-CEF93D89B2CE}"
	envOuterCLSID = "{BF141A63-327B-438a-B9BF-2C188F13B7AD}"
	envInnerCLSID = "{78570023-8373-4a19-BA80-2F150738EA19}"
	// Files ([MS-GPPREF] §2.2.1.7). Machine- or user-scope via Scope.
	filesCSEGUID    = "{7150F9BF-48AD-4da4-A49C-29EF4A8369BA}"
	filesToolGUID   = "{3BAE7E51-E3F4-41D0-853D-9BB9FD47605F}"
	filesOuterCLSID = "{215B2E53-57CE-475c-80FE-9EEC14635851}"
	filesInnerCLSID = "{50BE44C8-567A-4ed1-B1D0-9234FE1F38AF}"
	// Folders ([MS-GPPREF] §2.2.1.8). Machine- or user-scope via Scope.
	foldersCSEGUID    = "{6232C319-91AC-4931-9385-E70C2B099F0E}"
	foldersToolGUID   = "{3EC4E9D3-714D-471F-88DC-4DD4471AAB47}"
	foldersOuterCLSID = "{77CC39E7-3D16-4f8f-AF86-EC0BBEE2C861}"
	foldersInnerCLSID = "{07DA02F5-F9CD-4397-A550-4AE21B6B4BD3}"
	// Ini Files ([MS-GPPREF] §2.2.1.9). Machine- or user-scope via Scope.
	iniCSEGUID    = "{74EE6C03-5363-4554-B161-627540339CAB}"
	iniToolGUID   = "{516FC620-5D34-4B08-8165-6A06B623EDEB}"
	iniOuterCLSID = "{694C651A-08F2-47fa-A427-34C4F62BA207}"
	iniInnerCLSID = "{EEFACE84-D3D8-4680-8D4B-BF103E759448}"
	// Printers ([MS-GPPREF] §2.2.1.15). Machine- or user-scope via Scope. Three inner variants in one file.
	printersCSEGUID    = "{BC75B1ED-5833-4858-9BB8-CBF0B166DF9D}"
	printersToolGUID   = "{A8C42CEA-CDB8-4388-97F4-5831F933DA84}"
	printersOuterCLSID = "{1F577D12-3D1B-471e-A1B7-060317597B9C}"
	sharedPrinterCLSID = "{9A5E9697-9095-436d-A0EE-4D128FDFBCE5}"
	portPrinterCLSID   = "{C3A739D2-4A44-401e-9F9D-88E5E77DFB3E}"
	localPrinterCLSID  = "{F08996D5-568B-45f5-BB7A-D3FB1E370B0A}"
	// Scheduled Tasks ([MS-GPPREF] §2.2.1.18). Machine- or user-scope via Scope. Task (scheduled, with
	// Triggers) and ImmediateTask (runs on the next GP refresh).
	schedTasksCSEGUID    = "{AADCED64-746C-4633-A97C-D61349046527}"
	schedTasksToolGUID   = "{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}"
	schedTasksOuterCLSID = "{CC63F200-7309-4ba0-B154-A71CD118DBCC}"
	taskInnerCLSID       = "{2DEECB1C-261F-4e13-9B21-16FB83BC03BD}"
	immediateTaskCLSID   = "{9F030D12-DDA3-4C26-8548-B7CE9151166A}"
	taskV2CLSID          = "{D8896631-B747-47a7-84A6-C155337F3BC8}"
	immediateTaskV2CLSID = "{9756B581-76EC-4169-9AFC-0CA8D43ADB5F}"
	// Network Shares ([MS-GPPREF] §2.2.1.13). Machine-scope.
	netSharesCSEGUID    = "{6A4C88C6-C502-4f74-8F60-2CB23EDC24E2}"
	netSharesToolGUID   = "{BFCBBEB0-9DF4-4c0c-A728-434EA66A0373}"
	netSharesOuterCLSID = "{520870D8-A6E7-47e8-A8D8-E6A4E76EAEC2}"
	netShareInnerCLSID  = "{2888C5E7-94FC-4739-90AA-2C1536D68BC0}"
	// Devices ([MS-GPPREF] §2.2.1.4). Machine-scope. Enable/disable device classes.
	devicesCSEGUID    = "{1A6364EB-776B-4120-ADE1-B63A406A76B5}"
	devicesToolGUID   = "{1b767e9a-7be4-4d35-85c1-2e174a7ba951}"
	devicesOuterCLSID = "{4DD26924-3F32-47aa-BF33-36D51BD1E54E}"
	deviceInnerCLSID  = "{2E1C95D0-85FB-403a-A57C-A508854FB7C8}"
	// Data Sources ([MS-GPPREF] §2.2.1.2). Machine- or user-scope via Scope. ODBC DSNs.
	dataSourcesCSEGUID    = "{728EE579-943C-4519-9EF7-AB56765798ED}"
	dataSourcesToolGUID   = "{1612b55c-243c-48dd-a449-ffc097b19776}"
	dataSourcesOuterCLSID = "{380F820F-F21B-41ac-A3CC-24D4F80F067B}"
	dataSourceInnerCLSID  = "{5C209626-D820-4d69-8D50-1FACD6214488}"
	// Control Panel preference types ([MS-GPPREF] §2.2.1): CSE/tool GUIDs (outer/inner CLSIDs sit next to
	// each type's renderer).
	regionalCSEGUID   = "{E5094040-C46C-4115-B030-04FB2E545B00}"
	regionalToolGUID  = "{B9CCA4DE-E2B9-4CBD-BF7D-11B6EBFBDDF7}"
	startMenuCSEGUID  = "{E4F48E54-F38D-4884-BFB9-D4D2E5729C18}"
	startMenuToolGUID = "{CF848D48-888D-4F45-B530-6A201E62A605}"
	folderOptCSEGUID  = "{A3F3E39B-5D83-4940-B954-28315B82F0A8}"
	folderOptToolGUID = "{3BFAE46A-7F3A-467B-8CEA-6AA34DC71F53}"
	powerCSEGUID      = "{E62688F0-25FD-4c90-BFF5-F508B9D2E31F}"
	powerToolGUID     = "{9AD2BAFE-63B4-4883-A08C-C3C6196BCAFD}"
	netOptCSEGUID     = "{3A0DBA37-F8B2-4356-83DE-3E90BD5C261F}"
	netOptToolGUID    = "{949FB894-E883-42C6-88C1-29169720E8CA}"
	// changedStamp is a fixed, valid datetime so renders are byte-deterministic (the attribute is display-only
	// metadata for GPMC; Windows ignores it when applying). Churn is gated on the semantic content hash, not
	// on a wall clock.
	changedStamp = "2020-01-01 00:00:00"
)

// Preferences is CNDS's compact JSON model (the ConfigMap content). One field per supported GPP type. Every
// item type carries an optional ILT via Filters.
type Preferences struct {
	DriveMaps      []DriveMap      `json:"driveMaps,omitempty"`      // user-scope
	LocalGroups    []LocalGroup    `json:"localGroups,omitempty"`    // machine-scope
	RegistryItems  []RegistryItem  `json:"registry,omitempty"`       // machine or user, per item
	Shortcuts      []Shortcut      `json:"shortcuts,omitempty"`      // machine or user, per item
	Services       []Service       `json:"services,omitempty"`       // machine-scope
	EnvVars        []EnvVar        `json:"environment,omitempty"`    // machine or user, per item
	Files          []FileItem      `json:"files,omitempty"`          // machine or user, per item
	Folders        []FolderItem    `json:"folders,omitempty"`        // machine or user, per item
	IniFiles       []IniItem       `json:"iniFiles,omitempty"`       // machine or user, per item
	Printers       []Printer       `json:"printers,omitempty"`       // machine or user, per item
	ScheduledTasks []ScheduledTask `json:"scheduledTasks,omitempty"` // machine or user, per item
	NetworkShares  []NetworkShare  `json:"networkShares,omitempty"`  // machine-scope
	Devices        []Device        `json:"devices,omitempty"`        // machine-scope
	DataSources    []DataSource    `json:"dataSources,omitempty"`    // machine or user, per item
	// FolderOptions is the typed File Explorer "Folder Options" preference (Vista+ or classic XP folder-view
	// toggles): named, validated fields instead of raw MS-GPPREF attributes. User-scope.
	FolderOptions []FolderOptionsPref `json:"folderOptions,omitempty"`
	// FileTypes are the typed "Folder Options → File Type" file-extension associations. User-scope.
	FileTypes []FileTypePref `json:"fileTypes,omitempty"`
	// OpenWith are the typed "Folder Options → Open With" default-application associations. User-scope.
	OpenWith []OpenWithPref `json:"openWith,omitempty"`
	// RegionalOptions is the typed "Regional Options" preference (user locale + number/currency/time/date
	// formats). User-scope.
	RegionalOptions []RegionalOptionsPref `json:"regionalOptions,omitempty"`
	// NetworkOptions is the typed "Network Options" preference (VPN / dial-up connections). User-scope.
	NetworkOptions []NetworkOptionPref `json:"networkOptions,omitempty"`
	// PowerOptions is the typed "Power Options" preference (global options, XP power schemes, Vista+ power
	// plans). Machine-scope.
	PowerOptions []PowerOptionPref `json:"powerOptions,omitempty"`
	// StartMenu is the typed "Start Menu" preference (Windows XP / Vista+ Start menu layout). User-scope.
	StartMenu []StartMenuPref `json:"startMenu,omitempty"`
}

// LocalGroup models one Local Users and Groups "Group" item ([MS-GPPREF] §2.2.1.11) — managing the
// membership of a LOCAL group on domain machines (the common case: add a domain group to local
// Administrators). Machine-scope.
type LocalGroup struct {
	// Action is Create, Replace, Update or Delete — C | R | U | D (default U).
	Action string `json:"action,omitempty"`
	// GroupName is the targeted local group, e.g. "Administrators (built-in)". Required unless GroupSid is set.
	GroupName string `json:"groupName,omitempty"`
	// GroupSid is the local group SID; takes precedence over GroupName when set, e.g. "S-1-5-32-544"
	// (built-in Administrators) — robust across OS languages.
	GroupSid string `json:"groupSid,omitempty"`
	// NewName renames the local group (optional).
	NewName string `json:"newName,omitempty"`
	// Description of the local group (optional).
	Description string `json:"description,omitempty"`
	// DeleteAllUsers / DeleteAllGroups empty the current user/group members before applying Members.
	DeleteAllUsers  *bool `json:"deleteAllUsers,omitempty"`
	DeleteAllGroups *bool `json:"deleteAllGroups,omitempty"`
	// Members to add or remove.
	Members []GroupMember `json:"members,omitempty"`
	// ILT is the optional Item-Level Targeting for this item.
	ILT    *FilterSet `json:"ilt,omitempty"`
	Common *Common    `json:"common,omitempty"`
}

// GroupMember is one member to add to / remove from a local group ([MS-GPPREF] §2.2.1.11 Member).
type GroupMember struct {
	// Name of the member, e.g. "CORP\\ingenieurs" (a domain group) or a user. Required unless Sid is set.
	Name string `json:"name,omitempty"`
	// Sid of the member; takes precedence over Name when set.
	Sid string `json:"sid,omitempty"`
	// Action is ADD (default) or REMOVE.
	Action string `json:"action,omitempty"`
}

// RenderedPreference is one rendered GPP file to materialize in SYSVOL, with the CSE it requires.
type RenderedPreference struct {
	RelPath  string // relative to the GPO dir, e.g. "User/Preferences/Drives/Drives.xml"
	Content  []byte
	Class    string // "user" or "machine" — which version half-word and gPC*ExtensionNames attribute
	CSEAttr  string // "gPCUserExtensionNames" or "gPCMachineExtensionNames"
	CSEGUID  string // the CSE GUID (keyed, upper-cased at merge)
	CSEGroup string // the full "[{CSE}{tool}]" inner group (without the outer [])
}

// managedPreferencePaths is every SYSVOL file CNDS's preference engine may own; a path not produced for the
// current CR is removed, so dropping a type from the model cleans up its file.
var managedPreferencePaths = []string{
	"User/Preferences/Drives/Drives.xml",
	"Machine/Preferences/Groups/Groups.xml",
	"User/Preferences/Registry/Registry.xml",
	"Machine/Preferences/Registry/Registry.xml",
	"User/Preferences/Shortcuts/Shortcuts.xml",
	"Machine/Preferences/Shortcuts/Shortcuts.xml",
	"Machine/Preferences/Services/Services.xml",
	"User/Preferences/EnvironmentVariables/EnvironmentVariables.xml",
	"Machine/Preferences/EnvironmentVariables/EnvironmentVariables.xml",
	"User/Preferences/Files/Files.xml",
	"Machine/Preferences/Files/Files.xml",
	"User/Preferences/Folders/Folders.xml",
	"Machine/Preferences/Folders/Folders.xml",
	"User/Preferences/IniFiles/IniFiles.xml",
	"Machine/Preferences/IniFiles/IniFiles.xml",
	"User/Preferences/Printers/Printers.xml",
	"Machine/Preferences/Printers/Printers.xml",
	"User/Preferences/ScheduledTasks/ScheduledTasks.xml",
	"Machine/Preferences/ScheduledTasks/ScheduledTasks.xml",
	"Machine/Preferences/NetworkShares/NetworkShares.xml",
	"User/Preferences/NetworkShares/NetworkShares.xml",
	"Machine/Preferences/Devices/Devices.xml",
	"User/Preferences/Devices/Devices.xml",
	"User/Preferences/DataSources/DataSources.xml",
	"Machine/Preferences/DataSources/DataSources.xml",
	"User/Preferences/RegionalOptions/RegionalOptions.xml",
	"Machine/Preferences/RegionalOptions/RegionalOptions.xml",
	"User/Preferences/StartMenuTaskbar/StartMenuTaskbar.xml",
	"Machine/Preferences/StartMenuTaskbar/StartMenuTaskbar.xml",
	"User/Preferences/FolderOptions/FolderOptions.xml",
	"Machine/Preferences/FolderOptions/FolderOptions.xml",
	"User/Preferences/PowerOptions/PowerOptions.xml",
	"Machine/Preferences/PowerOptions/PowerOptions.xml",
	"User/Preferences/NetworkOptions/NetworkOptions.xml",
	"Machine/Preferences/NetworkOptions/NetworkOptions.xml",
}

// SIDResolver maps a domain principal name (a sAMAccountName, "DOM\name", or "name@realm") to its SID
// string (S-1-5-…), or "" when it cannot be resolved. On a Managed DC the agent backs this with samdb.
type SIDResolver func(name string) string

// ResolveSIDs fills in the SIDs of domain principals referenced by name in the preferences, so name-only
// input works. The Windows CSEs resolve an ILT group filter and a Local Users and Groups target/member by
// SID; given only a NetBIOS name they often fail silently (the item carries bypassErrors="1"). GPME always
// writes the SID; the agent does the same here, resolving via samdb (built-in groups use their well-known
// SID). A no-op when resolve is nil (keeps the pure renderers testable). Call before RenderPreferences.
func ResolveSIDs(p *Preferences, resolve SIDResolver) {
	if p == nil || resolve == nil {
		return
	}
	for _, fs := range p.filterSets() {
		resolveFilterSIDs(fs.Filters, resolve)
	}
	for i := range p.LocalGroups {
		g := &p.LocalGroups[i]
		if g.GroupSid == "" {
			if wk := builtinGroupSID(g.GroupName); wk != "" {
				g.GroupSid = wk
			} else if g.GroupName != "" {
				g.GroupSid = resolve(g.GroupName)
			}
		}
		for j := range g.Members {
			if m := &g.Members[j]; m.Sid == "" && m.Name != "" {
				m.Sid = resolve(m.Name)
			}
		}
	}
}

// resolveFilterSIDs populates the "sid" attribute of every ILT Group filter (recursing into Collections)
// from its "name" when the caller did not supply one.
func resolveFilterSIDs(filters []Filter, resolve SIDResolver) {
	for i := range filters {
		f := &filters[i]
		if strings.EqualFold(f.Type, "Group") && f.Attrs != nil && f.Attrs["sid"] == "" && f.Attrs["name"] != "" {
			if sid := resolve(f.Attrs["name"]); sid != "" {
				f.Attrs["sid"] = sid
			}
		}
		resolveFilterSIDs(f.Children, resolve)
	}
}

// filterSets returns every non-nil ILT FilterSet referenced by the model's items.
func (p *Preferences) filterSets() []*FilterSet {
	var out []*FilterSet
	add := func(fs *FilterSet) {
		if fs != nil {
			out = append(out, fs)
		}
	}
	for i := range p.DriveMaps {
		add(p.DriveMaps[i].ILT)
	}
	for i := range p.LocalGroups {
		add(p.LocalGroups[i].ILT)
	}
	for i := range p.RegistryItems {
		add(p.RegistryItems[i].ILT)
	}
	for i := range p.Shortcuts {
		add(p.Shortcuts[i].ILT)
	}
	for i := range p.Services {
		add(p.Services[i].ILT)
	}
	for i := range p.EnvVars {
		add(p.EnvVars[i].ILT)
	}
	for i := range p.Files {
		add(p.Files[i].ILT)
	}
	for i := range p.Folders {
		add(p.Folders[i].ILT)
	}
	for i := range p.IniFiles {
		add(p.IniFiles[i].ILT)
	}
	for i := range p.Printers {
		add(p.Printers[i].ILT)
	}
	for i := range p.ScheduledTasks {
		add(p.ScheduledTasks[i].ILT)
	}
	for i := range p.NetworkShares {
		add(p.NetworkShares[i].ILT)
	}
	for i := range p.Devices {
		add(p.Devices[i].ILT)
	}
	for i := range p.DataSources {
		add(p.DataSources[i].ILT)
	}
	for i := range p.FolderOptions {
		add(p.FolderOptions[i].ILT)
	}
	for i := range p.FileTypes {
		add(p.FileTypes[i].ILT)
	}
	for i := range p.OpenWith {
		add(p.OpenWith[i].ILT)
	}
	for i := range p.RegionalOptions {
		add(p.RegionalOptions[i].ILT)
	}
	for i := range p.NetworkOptions {
		add(p.NetworkOptions[i].ILT)
	}
	for i := range p.PowerOptions {
		add(p.PowerOptions[i].ILT)
	}
	for i := range p.StartMenu {
		add(p.StartMenu[i].ILT)
	}
	return out
}

// FolderOptionsPref is the typed GPP "Folder Options" item: named, validated fields instead of raw
// MS-GPPREF attributes. Kind "vista" (default, GlobalFolderOptionsVista) or "xp" (classic
// GlobalFolderOptions) selects the inner element. Each optional field maps to a File Explorer folder
// option; a nil field is left unset. User-scope.
type FolderOptionsPref struct {
	// Kind is "vista" (default) or "xp".
	Kind string `json:"kind,omitempty"`
	// Name is the GPMC display name of the item (default "Folder Options").
	Name string `json:"name,omitempty"`
	// Action is C|R|U|D (default U).
	Action string `json:"action,omitempty"`

	// Shared by vista and xp:
	ShowHiddenFiles                       *bool `json:"showHiddenFiles,omitempty"`                       // hidden SHOW/HIDE
	ShowFileExtensions                    *bool `json:"showFileExtensions,omitempty"`                    // hideFileExt (0 shows)
	ShowProtectedOperatingSystemFiles     *bool `json:"showProtectedOperatingSystemFiles,omitempty"`     // showSuperHidden
	ShowFullPathInTitleBar                *bool `json:"showFullPathInTitleBar,omitempty"`                // fullPath
	ShowPopupDescriptions                 *bool `json:"showPopupDescriptions,omitempty"`                 // showInfoTip
	ShowEncryptedOrCompressedFilesInColor *bool `json:"showEncryptedOrCompressedFilesInColor,omitempty"` // showCompColor
	LaunchFolderWindowsInSeparateProcess  *bool `json:"launchFolderWindowsInSeparateProcess,omitempty"`  // separateProcess
	RestorePreviousFolderWindowsAtLogon   *bool `json:"restorePreviousFolderWindowsAtLogon,omitempty"`   // persistBrowsers

	// Vista (GlobalFolderOptionsVista) only:
	ShowDriveLetters                 *bool `json:"showDriveLetters,omitempty"`                        // showDriveLetter
	DisplayIconsInsteadOfThumbnails  *bool `json:"displayIconsInsteadOfThumbnails,omitempty"`         // alwaysShowIcons
	AlwaysShowMenus                  *bool `json:"alwaysShowMenus,omitempty"`                         // alwaysShowMenus
	ShowFileSizeInFolderTips         *bool `json:"showFileSizeInFolderTips,omitempty"`                // displayFileSize
	UseCheckBoxesToSelectItems       *bool `json:"useCheckBoxesToSelectItems,omitempty"`              // useCheckBoxes
	UseSharingWizard                 *bool `json:"useSharingWizard,omitempty"`                        // useSharingWizard
	ShowPreviewHandlersInPreviewPane *bool `json:"showPreviewHandlersInPreviewPane,omitempty"`        // showPreviewHandlers
	DisplayFileIconOnThumbnails      *bool `json:"displayFileIconOnThumbnails,omitempty"`             // displayIconThumb
	DisplaySimpleFolderViewInNavPane *bool `json:"displaySimpleFolderViewInNavigationPane,omitempty"` // displaySimpleFolders
	UseClassicViewBehaviors          *bool `json:"useClassicViewBehaviors,omitempty"`                 // classicViewState
	// TypingInListView: "selectItem" (select the typed item) or "typeInSearchBox".
	TypingInListView string `json:"typingInListView,omitempty"` // listViewTyping SELECT/AUTO

	// Classic (xp, GlobalFolderOptions) only:
	SearchForNetworkFoldersAndPrinters *bool `json:"searchForNetworkFoldersAndPrinters,omitempty"` // noNetCrawling
	ShowFileSizeInFolderTipsXP         *bool `json:"showFileSizeInFolderTipsClassic,omitempty"`    // folderContentsInfoTip
	ShowSimpleFolderView               *bool `json:"showSimpleFolderView,omitempty"`               // friendlyTree
	ShowFullPathInAddressBar           *bool `json:"showFullPathInAddressBar,omitempty"`           // fullPathAddress
	CacheThumbnails                    *bool `json:"cacheThumbnails,omitempty"`                    // disableThumbnailCache
	ShowControlPanelInMyComputer       *bool `json:"showControlPanelInMyComputer,omitempty"`       // showControlPanel
	UseSimpleFileSharing               *bool `json:"useSimpleFileSharing,omitempty"`               // forceGuest
	ShowContentsOfSystemFolders        *bool `json:"showContentsOfSystemFolders,omitempty"`        // webViewBarricade

	ILT    *FilterSet `json:"ilt,omitempty"`
	Common *Common    `json:"common,omitempty"`
}

// FileTypePref is the typed GPP "Folder Options → File Type" item: a file-extension association rendered to
// the FileType element [MS-GPPREF]. User-scope, same file/CSE as Folder Options.
type FileTypePref struct {
	FileExtension    string  `json:"fileExtension"`                      // fileExt (required)
	Application      string  `json:"application"`                        // application description (required)
	AppProgID        string  `json:"appProgID"`                          // appProgID (required)
	Action           string  `json:"action,omitempty"`                   // C|R|U|D
	HasActions       *bool   `json:"hasActions,omitempty"`               // configActions
	IconPath         *string `json:"iconPath,omitempty"`                 // iconPath
	IconIndex        *string `json:"iconIndex,omitempty"`                // iconIndex
	ConfirmOpen      *bool   `json:"confirmOpenAfterDownload,omitempty"` // confirmOpen
	AlwaysShowExt    *bool   `json:"alwaysShowExtension,omitempty"`      // alwaysShow
	BrowseSameWindow *bool   `json:"browseInSameWindow,omitempty"`       // sameWindow
	// Action details (the GPME file-type "Actions"); set HasActions=true to apply:
	ActionName       string     `json:"actionName,omitempty"`        // name: the action's description (e.g. open, edit)
	ActionApp        string     `json:"actionApplication,omitempty"` // appUsed: application for the action
	IsDefaultAction  *bool      `json:"isDefaultAction,omitempty"`   // default: make this the default action
	UseDDE           *bool      `json:"useDDE,omitempty"`            // useDDE
	DDEMessage       string     `json:"ddeMessage,omitempty"`        // ddeMessage
	DDEApplication   string     `json:"ddeApplication,omitempty"`    // ddeApplication
	DDEAppNotRunning string     `json:"ddeAppNotRunning,omitempty"`  // ddeAppNotRunning
	ILT              *FilterSet `json:"ilt,omitempty"`
	Common           *Common    `json:"common,omitempty"`
}

// OpenWithPref is the typed GPP "Folder Options → Open With" item: a default-application association
// rendered to the OpenWith element [MS-GPPREF]. User-scope, same file/CSE as Folder Options.
type OpenWithPref struct {
	FileExtension   string     `json:"fileExtension"`     // fileExtension (required)
	ApplicationPath string     `json:"applicationPath"`   // applicationPath (required)
	Action          string     `json:"action,omitempty"`  // C|R|U|D
	Default         *bool      `json:"default,omitempty"` // default
	ILT             *FilterSet `json:"ilt,omitempty"`
	Common          *Common    `json:"common,omitempty"`
}

const (
	folderOptOuterCLSID      = "{8AB5F5D7-F676-48ab-A94E-1186E120EFDC}"
	folderOptVistaInnerCLSID = "{DBF1E3CD-4CA2-407c-BE84-5F67D3BE754D}"
	folderOptXpInnerCLSID    = "{E7632293-E3FC-4fee-9CD3-584C95D8D2A0}"
	fileTypeInnerCLSID       = "{580C4D3B-7A89-44d0-92D2-C105702C7BD0}"
	openWithInnerCLSID       = "{100B9C09-906A-4f5a-9C41-1BD98B6CA022}"
)

// RenderFolderOptionsXML renders User\Preferences\FolderOptions\FolderOptions.xml from the typed model,
// faithful to [MS-GPPREF]. One file holds every Folder Options inner element: GlobalFolderOptionsVista and
// GlobalFolderOptions (folder-view toggles), FileType and OpenWith (file associations). Returns nil when all
// slices are empty.
func RenderFolderOptionsXML(gpoGUID string, items []FolderOptionsPref, fileTypes []FileTypePref, openWith []OpenWithPref) ([]byte, error) {
	if len(items) == 0 && len(fileTypes) == 0 && len(openWith) == 0 {
		return nil, nil
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString(`<FolderOptions clsid="` + folderOptOuterCLSID + `">` + "\n")

	for i, fo := range items {
		action, err := normAction(fo.Action)
		if err != nil {
			return nil, err
		}
		props := []xmlAttr{{"action", action}}
		add := func(attr string, v *bool) {
			if v != nil {
				props = append(props, xmlAttr{attr, b1(v, false)})
			}
		}
		if fo.ShowHiddenFiles != nil {
			v := "HIDE"
			if *fo.ShowHiddenFiles {
				v = "SHOW"
			}
			props = append(props, xmlAttr{"hidden", v})
		}
		if fo.ShowFileExtensions != nil {
			v := "1" // hideFileExt=1 hides extensions
			if *fo.ShowFileExtensions {
				v = "0"
			}
			props = append(props, xmlAttr{"hideFileExt", v})
		}
		// Shared attributes (both elements):
		add("showSuperHidden", fo.ShowProtectedOperatingSystemFiles)
		add("fullPath", fo.ShowFullPathInTitleBar)
		add("showInfoTip", fo.ShowPopupDescriptions)
		add("showCompColor", fo.ShowEncryptedOrCompressedFilesInColor)
		add("separateProcess", fo.LaunchFolderWindowsInSeparateProcess)
		add("persistBrowsers", fo.RestorePreviousFolderWindowsAtLogon)

		var innerName, innerCLSID string
		switch strings.ToLower(strings.TrimSpace(fo.Kind)) {
		case "", "vista":
			innerName, innerCLSID = "GlobalFolderOptionsVista", folderOptVistaInnerCLSID
			add("showDriveLetter", fo.ShowDriveLetters)
			add("alwaysShowIcons", fo.DisplayIconsInsteadOfThumbnails)
			add("alwaysShowMenus", fo.AlwaysShowMenus)
			add("displayFileSize", fo.ShowFileSizeInFolderTips)
			add("useCheckBoxes", fo.UseCheckBoxesToSelectItems)
			add("useSharingWizard", fo.UseSharingWizard)
			add("showPreviewHandlers", fo.ShowPreviewHandlersInPreviewPane)
			add("displayIconThumb", fo.DisplayFileIconOnThumbnails)
			add("displaySimpleFolders", fo.DisplaySimpleFolderViewInNavPane)
			add("classicViewState", fo.UseClassicViewBehaviors)
			if t := strings.TrimSpace(fo.TypingInListView); t != "" {
				switch strings.ToLower(t) {
				case "selectitem", "select":
					props = append(props, xmlAttr{"listViewTyping", "SELECT"})
				case "typeinsearchbox", "auto":
					props = append(props, xmlAttr{"listViewTyping", "AUTO"})
				default:
					return nil, fmt.Errorf("folder options typingInListView %q: want selectItem or typeInSearchBox", fo.TypingInListView)
				}
			}
		case "xp":
			innerName, innerCLSID = "GlobalFolderOptions", folderOptXpInnerCLSID
			add("noNetCrawling", fo.SearchForNetworkFoldersAndPrinters)
			add("folderContentsInfoTip", fo.ShowFileSizeInFolderTipsXP)
			add("friendlyTree", fo.ShowSimpleFolderView)
			add("fullPathAddress", fo.ShowFullPathInAddressBar)
			add("disableThumbnailCache", fo.CacheThumbnails)
			add("showControlPanel", fo.ShowControlPanelInMyComputer)
			add("forceGuest", fo.UseSimpleFileSharing)
			add("webViewBarricade", fo.ShowContentsOfSystemFolders)
		default:
			return nil, fmt.Errorf("folder options %q: kind must be vista or xp, got %q", fo.Name, fo.Kind)
		}
		name := orDefault(fo.Name, "Folder Options")
		it := prefItem{name: name, action: action, uid: stableUID(gpoGUID, "folderopt", innerName, name, fmt.Sprint(i)), props: props, ilt: fo.ILT, common: fo.Common}
		if err := writePrefItem(&sb, innerName, innerCLSID, it); err != nil {
			return nil, err
		}
	}

	for i, ft := range fileTypes {
		action, err := normAction(ft.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(ft.FileExtension) == "" || strings.TrimSpace(ft.AppProgID) == "" {
			return nil, fmt.Errorf("file type %q: fileExtension and appProgID are required", ft.FileExtension)
		}
		props := []xmlAttr{{"action", action}, {"fileExt", ft.FileExtension}, {"application", ft.Application}, {"appProgID", ft.AppProgID}}
		if ft.HasActions != nil {
			props = append(props, xmlAttr{"configActions", b1(ft.HasActions, false)})
		}
		if ft.IconPath != nil {
			props = append(props, xmlAttr{"iconPath", *ft.IconPath})
		}
		if ft.IconIndex != nil {
			props = append(props, xmlAttr{"iconIndex", *ft.IconIndex})
		}
		if ft.ConfirmOpen != nil {
			props = append(props, xmlAttr{"confirmOpen", b1(ft.ConfirmOpen, false)})
		}
		if ft.AlwaysShowExt != nil {
			props = append(props, xmlAttr{"alwaysShow", b1(ft.AlwaysShowExt, false)})
		}
		if ft.BrowseSameWindow != nil {
			props = append(props, xmlAttr{"sameWindow", b1(ft.BrowseSameWindow, false)})
		}
		props = appendIf(props, "name", ft.ActionName, "appUsed", ft.ActionApp)
		if ft.IsDefaultAction != nil {
			props = append(props, xmlAttr{"default", b1(ft.IsDefaultAction, false)})
		}
		if ft.UseDDE != nil {
			props = append(props, xmlAttr{"useDDE", b1(ft.UseDDE, false)})
		}
		props = appendIf(props, "ddeMessage", ft.DDEMessage, "ddeApplication", ft.DDEApplication, "ddeAppNotRunning", ft.DDEAppNotRunning)
		it := prefItem{name: ft.FileExtension, action: action, uid: stableUID(gpoGUID, "filetype", ft.FileExtension, fmt.Sprint(i)), props: props, ilt: ft.ILT, common: ft.Common}
		if err := writePrefItem(&sb, "FileType", fileTypeInnerCLSID, it); err != nil {
			return nil, err
		}
	}

	for i, ow := range openWith {
		action, err := normAction(ow.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(ow.FileExtension) == "" || strings.TrimSpace(ow.ApplicationPath) == "" {
			return nil, fmt.Errorf("open with %q: fileExtension and applicationPath are required", ow.FileExtension)
		}
		props := []xmlAttr{{"action", action}, {"fileExtension", ow.FileExtension}, {"applicationPath", ow.ApplicationPath}}
		if ow.Default != nil {
			props = append(props, xmlAttr{"default", b1(ow.Default, false)})
		}
		it := prefItem{name: ow.FileExtension, action: action, uid: stableUID(gpoGUID, "openwith", ow.FileExtension, fmt.Sprint(i)), props: props, ilt: ow.ILT, common: ow.Common}
		if err := writePrefItem(&sb, "OpenWith", openWithInnerCLSID, it); err != nil {
			return nil, err
		}
	}

	sb.WriteString("</FolderOptions>\n")
	return []byte(sb.String()), nil
}

// RegionalOptionsPref is the typed GPP "Regional Options" item: the user locale and the number, currency,
// time and date format overrides. Each optional field maps to an attribute of the RegionalOptions element
// [MS-GPPREF] (which the client applies via SetLocaleInfo); a nil field is left unset. User-scope.
type RegionalOptionsPref struct {
	Name   string `json:"name,omitempty"`
	Action string `json:"action,omitempty"`

	Locale      *string `json:"locale,omitempty"`      // localeId
	DisplayName *string `json:"displayName,omitempty"` // localName (management-console label only)

	DecimalSymbol         *string `json:"decimalSymbol,omitempty"`         // numDeciSymbol
	NumberOfDecimalDigits *string `json:"numberOfDecimalDigits,omitempty"` // numNumDecimals
	DigitGroupingSymbol   *string `json:"digitGroupingSymbol,omitempty"`   // numGrpSymbol
	DigitGrouping         *string `json:"digitGrouping,omitempty"`         // numDigitGrpFmt
	NegativeSign          *string `json:"negativeSign,omitempty"`          // numNegSymbol
	NegativeNumberFormat  *string `json:"negativeNumberFormat,omitempty"`  // numNegFormat
	DisplayLeadingZeros   *string `json:"displayLeadingZeros,omitempty"`   // numLeadingZeros
	ListSeparator         *string `json:"listSeparator,omitempty"`         // numListSeparator
	MeasurementSystem     *string `json:"measurementSystem,omitempty"`     // numMeasurement

	CurrencySymbol         *string `json:"currencySymbol,omitempty"`         // currSymbol
	PositiveCurrencyFormat *string `json:"positiveCurrencyFormat,omitempty"` // currPosFormat
	NegativeCurrencyFormat *string `json:"negativeCurrencyFormat,omitempty"` // currNegFormat
	CurrencyDecimalSymbol  *string `json:"currencyDecimalSymbol,omitempty"`  // currDeciSymbol
	CurrencyDecimalDigits  *string `json:"currencyDecimalDigits,omitempty"`  // currNumDecimals
	CurrencyGroupingSymbol *string `json:"currencyGroupingSymbol,omitempty"` // currGrpSymbol
	CurrencyDigitGrouping  *string `json:"currencyDigitGrouping,omitempty"`  // currDigitGrpFmt

	TimeFormat    *string `json:"timeFormat,omitempty"`    // timeFormat
	TimeSeparator *string `json:"timeSeparator,omitempty"` // timeSeparator
	AMSymbol      *string `json:"amSymbol,omitempty"`      // timeAmSymbol
	PMSymbol      *string `json:"pmSymbol,omitempty"`      // timePmSymbol

	CalendarType    *string `json:"calendarType,omitempty"`    // dateInterpretYearMax
	ShortDateFormat *string `json:"shortDateFormat,omitempty"` // dateShortFormat
	DateSeparator   *string `json:"dateSeparator,omitempty"`   // dateSeparator
	LongDateFormat  *string `json:"longDateFormat,omitempty"`  // dateLongFormat

	ILT    *FilterSet `json:"ilt,omitempty"`
	Common *Common    `json:"common,omitempty"`
}

const (
	regionalOuterCLSID = "{BDBA23C2-DE02-434e-8D89-13E53CB6710B}"
	regionalInnerCLSID = "{C126A328-BECF-4acc-BA8D-C9C7F6B84E49}"
)

// RenderRegionalOptionsXML renders User\Preferences\RegionalOptions\RegionalOptions.xml from the typed
// model, faithful to [MS-GPPREF] RegionalOptions. Returns nil when there are none.
func RenderRegionalOptionsXML(gpoGUID string, items []RegionalOptionsPref) ([]byte, error) {
	if len(items) == 0 {
		return nil, nil
	}
	var pis []prefItem
	for i, r := range items {
		action, err := normAction(r.Action)
		if err != nil {
			return nil, err
		}
		props := []xmlAttr{{"action", action}}
		addS := func(attr string, v *string) {
			if v != nil {
				props = append(props, xmlAttr{attr, *v})
			}
		}
		addS("localeId", r.Locale)
		addS("localName", r.DisplayName)
		addS("numDeciSymbol", r.DecimalSymbol)
		addS("numNumDecimals", r.NumberOfDecimalDigits)
		addS("numGrpSymbol", r.DigitGroupingSymbol)
		addS("numDigitGrpFmt", r.DigitGrouping)
		addS("numNegSymbol", r.NegativeSign)
		addS("numNegFormat", r.NegativeNumberFormat)
		addS("numLeadingZeros", r.DisplayLeadingZeros)
		addS("numListSeparator", r.ListSeparator)
		addS("numMeasurement", r.MeasurementSystem)
		addS("currSymbol", r.CurrencySymbol)
		addS("currPosFormat", r.PositiveCurrencyFormat)
		addS("currNegFormat", r.NegativeCurrencyFormat)
		addS("currDeciSymbol", r.CurrencyDecimalSymbol)
		addS("currNumDecimals", r.CurrencyDecimalDigits)
		addS("currGrpSymbol", r.CurrencyGroupingSymbol)
		addS("currDigitGrpFmt", r.CurrencyDigitGrouping)
		addS("timeFormat", r.TimeFormat)
		addS("timeSeparator", r.TimeSeparator)
		addS("timeAmSymbol", r.AMSymbol)
		addS("timePmSymbol", r.PMSymbol)
		addS("dateInterpretYearMax", r.CalendarType)
		addS("dateShortFormat", r.ShortDateFormat)
		addS("dateSeparator", r.DateSeparator)
		addS("dateLongFormat", r.LongDateFormat)
		name := r.Name
		if name == "" {
			name = "Regional Options"
		}
		pis = append(pis, prefItem{name: name, action: action, uid: stableUID(gpoGUID, "regional", name, fmt.Sprint(i)), props: props, ilt: r.ILT, common: r.Common})
	}
	return renderPrefItems("Regional", regionalOuterCLSID, "RegionalOptions", regionalInnerCLSID, pis)
}

// NetworkOptionPref is the typed GPP "Network Options" item: a VPN or dial-up (DUN) connection, rendered to
// the VPN or DUN element [MS-GPPREF]. Kind selects which. User-scope.
type NetworkOptionPref struct {
	// Kind is "vpn" or "dun".
	Kind string `json:"kind"`
	// Name of the connection (required).
	Name string `json:"name"`
	// Action is C|R|U|D (default U).
	Action string `json:"action,omitempty"`
	// VisibleToUserOnly: true = connection visible only to the applied user; false = all users (user 1/0).
	VisibleToUserOnly *bool `json:"visibleToUserOnly,omitempty"`

	// DUN only:
	PhoneNumber *string `json:"phoneNumber,omitempty"` // phoneNumber

	// VPN only:
	ServerAddress          *string `json:"serverAddress,omitempty"`              // ipAddress (IPv4 or FQDN)
	ServerAddressIsFQDN    *bool   `json:"serverAddressIsFQDN,omitempty"`        // useDNS
	DialConnectionFirst    *string `json:"dialConnectionFirst,omitempty"`        // dialFirst (a DUN connection name)
	ShowTrayIcon           *bool   `json:"showTrayIcon,omitempty"`               // trayIcon
	ShowConnectionProgress *bool   `json:"showConnectionProgress,omitempty"`     // showProgress
	PromptForPassword      *bool   `json:"promptForPassword,omitempty"`          // showPassword
	PromptForDomain        *bool   `json:"promptForDomain,omitempty"`            // showDomain
	RedialCount            *string `json:"redialCount,omitempty"`                // redialCount
	RedialWaitSeconds      *string `json:"redialWaitSeconds,omitempty"`          // redialPause
	DisconnectIfIdle       *bool   `json:"disconnectIfIdle,omitempty"`           // idleDisconnect
	ReconnectAutomatically *bool   `json:"reconnectAutomatically,omitempty"`     // reconnect
	UseCustomVPNSettings   *bool   `json:"useCustomVpnSettings,omitempty"`       // customSettings
	RequireSecurePassword  *bool   `json:"requireSecurePassword,omitempty"`      // securePassword
	RequireDataEncryption  *bool   `json:"requireDataEncryption,omitempty"`      // secureData
	UseLogonCredentials    *bool   `json:"useWindowsLogonCredentials,omitempty"` // useLogon
	// VPNStrategy: VS_Default | VS_PptpOnly | VS_PptpFirst | VS_L2tpOnly | VS_L2tpFirst.
	VPNStrategy *string `json:"vpnStrategy,omitempty"`
	// EncryptionType: ET_None | ET_Optional | ET_Require | ET_RequireMax.
	EncryptionType *string `json:"encryptionType,omitempty"`
	AllowEAP       *bool   `json:"allowEAP,omitempty"`       // eap
	AllowPAP       *bool   `json:"allowPAP,omitempty"`       // pap
	AllowSPAP      *bool   `json:"allowSPAP,omitempty"`      // spap
	AllowCHAP      *bool   `json:"allowCHAP,omitempty"`      // chap
	AllowMSCHAP    *bool   `json:"allowMSCHAP,omitempty"`    // msChap
	AllowMSCHAPv2  *bool   `json:"allowMSCHAPv2,omitempty"`  // msChapV2
	AllowOldMSCHAP *bool   `json:"allowOldMSCHAP,omitempty"` // oldMsChap

	ILT    *FilterSet `json:"ilt,omitempty"`
	Common *Common    `json:"common,omitempty"`
}

const (
	netOptOuterCLSID = "{09686AD1-5D80-48ee-A940-690A6DF02A90}"
	vpnInnerCLSID    = "{0532F359-3205-4d32-ADB7-9AEC6402BECF}"
	dunInnerCLSID    = "{9B0D030D-9396-49c1-8DEF-08B35B5BB79E}"
)

var (
	vpnStrategies   = map[string]bool{"VS_Default": true, "VS_PptpOnly": true, "VS_PptpFirst": true, "VS_L2tpOnly": true, "VS_L2tpFirst": true}
	encryptionTypes = map[string]bool{"ET_None": true, "ET_Optional": true, "ET_Require": true, "ET_RequireMax": true}
)

// RenderNetworkOptionsXML renders User\Preferences\NetworkOptions\NetworkOptions.xml from the typed model,
// faithful to [MS-GPPREF] VPN/DUN. Returns nil when there are none.
func RenderNetworkOptionsXML(gpoGUID string, items []NetworkOptionPref) ([]byte, error) {
	if len(items) == 0 {
		return nil, nil
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString(`<NetworkOptions clsid="` + netOptOuterCLSID + `">` + "\n")
	for i, n := range items {
		action, err := normAction(n.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(n.Name) == "" {
			return nil, fmt.Errorf("network option: name is required")
		}
		// user is required by [MS-GPPREF] for both VPN and DUN and by the GPMC report generator (a missing
		// user crashes the Settings report with a NullReferenceException); always emit it (default 0 = all users).
		props := []xmlAttr{{"action", action}, {"user", b1(n.VisibleToUserOnly, false)}, {"name", n.Name}}
		addB := func(attr string, v *bool) {
			if v != nil {
				props = append(props, xmlAttr{attr, b1(v, false)})
			}
		}
		addS := func(attr string, v *string) {
			if v != nil {
				props = append(props, xmlAttr{attr, *v})
			}
		}
		var innerName, innerCLSID string
		switch strings.ToLower(strings.TrimSpace(n.Kind)) {
		case "dun":
			if n.PhoneNumber == nil || strings.TrimSpace(*n.PhoneNumber) == "" {
				return nil, fmt.Errorf("network option %q (dun): phoneNumber is required", n.Name)
			}
			innerName, innerCLSID = "DUN", dunInnerCLSID
			addS("phoneNumber", n.PhoneNumber)
		case "vpn":
			if n.ServerAddress == nil || strings.TrimSpace(*n.ServerAddress) == "" {
				return nil, fmt.Errorf("network option %q (vpn): serverAddress is required", n.Name)
			}
			innerName, innerCLSID = "VPN", vpnInnerCLSID
			addS("ipAddress", n.ServerAddress)
			addB("useDNS", n.ServerAddressIsFQDN)
			addS("dialFirst", n.DialConnectionFirst)
			addB("trayIcon", n.ShowTrayIcon)
			addB("showProgress", n.ShowConnectionProgress)
			addB("showPassword", n.PromptForPassword)
			addB("showDomain", n.PromptForDomain)
			addS("redialCount", n.RedialCount)
			addS("redialPause", n.RedialWaitSeconds)
			addB("idleDisconnect", n.DisconnectIfIdle)
			addB("reconnect", n.ReconnectAutomatically)
			addB("customSettings", n.UseCustomVPNSettings)
			addB("securePassword", n.RequireSecurePassword)
			addB("secureData", n.RequireDataEncryption)
			addB("useLogon", n.UseLogonCredentials)
			if n.VPNStrategy != nil {
				if !vpnStrategies[*n.VPNStrategy] {
					return nil, fmt.Errorf("network option %q: vpnStrategy %q invalid (VS_Default|VS_PptpOnly|VS_PptpFirst|VS_L2tpOnly|VS_L2tpFirst)", n.Name, *n.VPNStrategy)
				}
				props = append(props, xmlAttr{"vpnStrategy", *n.VPNStrategy})
			}
			if n.EncryptionType != nil {
				if !encryptionTypes[*n.EncryptionType] {
					return nil, fmt.Errorf("network option %q: encryptionType %q invalid (ET_None|ET_Optional|ET_Require|ET_RequireMax)", n.Name, *n.EncryptionType)
				}
				props = append(props, xmlAttr{"encryptionType", *n.EncryptionType})
			}
			addB("eap", n.AllowEAP)
			addB("pap", n.AllowPAP)
			addB("spap", n.AllowSPAP)
			addB("chap", n.AllowCHAP)
			addB("msChap", n.AllowMSCHAP)
			addB("msChapV2", n.AllowMSCHAPv2)
			addB("oldMsChap", n.AllowOldMSCHAP)
		default:
			return nil, fmt.Errorf("network option %q: kind must be vpn or dun, got %q", n.Name, n.Kind)
		}
		it := prefItem{name: n.Name, action: action, uid: stableUID(gpoGUID, "netopt", innerName, n.Name, fmt.Sprint(i)), props: props, ilt: n.ILT, common: n.Common}
		if err := writePrefItem(&sb, innerName, innerCLSID, it); err != nil {
			return nil, err
		}
	}
	sb.WriteString("</NetworkOptions>\n")
	return []byte(sb.String()), nil
}

// PowerPlanSettings is one side (AC or battery) of a Windows Vista+ power plan (GlobalPowerOptionsV2).
// A nil field is left unset.
type PowerPlanSettings struct {
	RequirePasswordOnWake    *bool   `json:"requirePasswordOnWake,omitempty"`       // requireWakePwd YES/NO
	TurnOffHardDiskSeconds   *string `json:"turnOffHardDiskSeconds,omitempty"`      // turnOffHD
	SleepAfterSeconds        *string `json:"sleepAfterSeconds,omitempty"`           // sleepAfter
	HibernateAfterSeconds    *string `json:"hibernateAfterSeconds,omitempty"`       // hibernate
	TurnOffDisplaySeconds    *string `json:"turnOffDisplaySeconds,omitempty"`       // displayOff
	AllowHybridSleep         *bool   `json:"allowHybridSleep,omitempty"`            // allowHybridSleep ON/OFF
	LinkStatePowerManagement *bool   `json:"linkStatePowerManagement,omitempty"`    // linkPwrMgmt ON/OFF
	AdaptiveDisplay          *bool   `json:"adaptiveDisplay,omitempty"`             // adaptive ON/OFF
	LowBatteryNotification   *bool   `json:"lowBatteryNotification,omitempty"`      // lowBatteryNot ON/OFF
	WhenLidClosed            *string `json:"whenLidClosed,omitempty"`               // lidClose (plan action)
	WhenPowerButtonPressed   *string `json:"whenPowerButtonPressed,omitempty"`      // pbAction (plan action)
	WhenStartMenuPowerAction *string `json:"whenStartMenuPowerAction,omitempty"`    // strtMenuAction (plan action)
	CriticalBatteryAction    *string `json:"criticalBatteryAction,omitempty"`       // critBatAction (plan action)
	LowBatteryAction         *string `json:"lowBatteryAction,omitempty"`            // lowBatteryAction (plan action)
	MinProcessorStatePercent *string `json:"minProcessorStatePercent,omitempty"`    // procStateMin 0-100
	MaxProcessorStatePercent *string `json:"maxProcessorStatePercent,omitempty"`    // procStateMax 0-100
	LowBatteryLevelPercent   *string `json:"lowBatteryLevelPercent,omitempty"`      // lowBatteryLvl 0-100
	CriticalBatteryLevelPct  *string `json:"criticalBatteryLevelPercent,omitempty"` // critBatteryLvl 0-100
}

// PowerOptionPref is the typed GPP "Power Options" item. Kind selects the inner element: "globalOptions"
// (legacy global settings), "scheme" (XP power scheme), or "plan" (Vista+ power plan). Machine-scope.
type PowerOptionPref struct {
	// Kind is "globalOptions", "scheme", or "plan".
	Kind string `json:"kind"`
	// Name of the scheme/plan (required for scheme and plan).
	Name string `json:"name,omitempty"`
	// Action is C|R|U|D (default U).
	Action string `json:"action,omitempty"`

	// kind=globalOptions (GlobalPowerOptions):
	WhenLidClosed             *string `json:"whenLidClosed,omitempty"`                   // closeLid DO_NOTHING/STAND_BY/HIBERNATE
	WhenPowerButtonPressed    *string `json:"whenPowerButtonPressed,omitempty"`          // pressPowerBtn DO_NOTHING/STAND_BY/HIBERNATE/ASK_ME/SHUTDOWN
	WhenSleepButtonPressed    *string `json:"whenSleepButtonPressed,omitempty"`          // pressSleepBtn (same set)
	ShowPowerIcon             *bool   `json:"showPowerIconInNotificationArea,omitempty"` // showIcon
	PromptForPasswordOnResume *bool   `json:"promptForPasswordOnResume,omitempty"`       // promptPassword
	EnableHibernation         *bool   `json:"enableHibernation,omitempty"`               // enableHibernation

	// kind=scheme (PowerScheme, XP) and kind=plan: whether this is the default.
	Default *bool `json:"default,omitempty"` // default

	// kind=scheme (PowerScheme, XP; times in hours):
	MonitorOffHoursAC        *string `json:"monitorOffHoursAC,omitempty"`        // monitorAc
	MonitorOffHoursOnBattery *string `json:"monitorOffHoursOnBattery,omitempty"` // monitorDc
	DiskOffHoursAC           *string `json:"diskOffHoursAC,omitempty"`           // hardDiskAc
	DiskOffHoursOnBattery    *string `json:"diskOffHoursOnBattery,omitempty"`    // hardDiskDc
	StandbyHoursAC           *string `json:"standbyHoursAC,omitempty"`           // standbyAc
	StandbyHoursOnBattery    *string `json:"standbyHoursOnBattery,omitempty"`    // standbyDc
	HibernateHoursAC         *string `json:"hibernateHoursAC,omitempty"`         // hibernateAc
	HibernateHoursOnBattery  *string `json:"hibernateHoursOnBattery,omitempty"`  // hibernateDc

	// kind=plan (GlobalPowerOptionsV2):
	NameGuid  *string            `json:"nameGuid,omitempty"`  // nameGuid
	OnAC      *PowerPlanSettings `json:"onAC,omitempty"`      // *AC attributes
	OnBattery *PowerPlanSettings `json:"onBattery,omitempty"` // *DC attributes

	ILT    *FilterSet `json:"ilt,omitempty"`
	Common *Common    `json:"common,omitempty"`
}

const (
	powerOuterCLSID       = "{7B0F9381-C3B8-4525-8167-87349B671D94}"
	globalPowerInnerCLSID = "{46D0DCC4-FC14-48fb-829B-854868C7DC16}"
	powerSchemeInnerCLSID = "{DE828AFA-7E71-480e-8081-5447CBE87754}"
	powerPlanInnerCLSID   = "{2B130A62-fc14-4572-91C3-5435C6A0C3FC}"
)

var (
	globalLidActions = map[string]bool{"DO_NOTHING": true, "STAND_BY": true, "HIBERNATE": true}
	globalBtnActions = map[string]bool{"DO_NOTHING": true, "STAND_BY": true, "HIBERNATE": true, "ASK_ME": true, "SHUTDOWN": true}
	planActions      = map[string]bool{"DO_NOTHING": true, "SLEEP": true, "HIBERNATE": true, "SHUT_DOWN": true}
)

// appendPlanSide appends one side (AC or DC) of a power plan. A GPP power plan is a COMPLETE snapshot:
// GPME always writes every setting for both sides, and the GPMC report generator crashes
// (NullReferenceException) on a partial GlobalPowerOptionsV2. So every setting is emitted for every side,
// using the user's value when set and a neutral default otherwise. suffix is "AC" or "DC"; a nil side
// renders all defaults.
func appendPlanSide(props *[]xmlAttr, s *PowerPlanSettings, suffix, name string) error {
	if s == nil {
		s = &PowerPlanSettings{}
	}
	bv := func(v *bool) bool {
		if v != nil {
			return *v
		}
		return true
	}
	emitS := func(attr string, v *string, def string) {
		val := def
		if v != nil {
			val = *v
		}
		*props = append(*props, xmlAttr{attr + suffix, val})
	}
	emitAct := func(attr string, v *string, def string) error {
		val := def
		if v != nil {
			if !planActions[*v] {
				return fmt.Errorf("power plan %q: %s%s %q invalid (DO_NOTHING|SLEEP|HIBERNATE|SHUT_DOWN)", name, attr, suffix, *v)
			}
			val = *v
		}
		*props = append(*props, xmlAttr{attr + suffix, val})
		return nil
	}
	yn := map[bool]string{true: "YES", false: "NO"}
	oo := map[bool]string{true: "ON", false: "OFF"}
	*props = append(*props, xmlAttr{"requireWakePwd" + suffix, yn[bv(s.RequirePasswordOnWake)]})
	emitS("turnOffHD", s.TurnOffHardDiskSeconds, "0")
	emitS("sleepAfter", s.SleepAfterSeconds, "0")
	emitS("hibernate", s.HibernateAfterSeconds, "0")
	emitS("displayOff", s.TurnOffDisplaySeconds, "0")
	*props = append(*props, xmlAttr{"allowHybridSleep" + suffix, oo[bv(s.AllowHybridSleep)]})
	*props = append(*props, xmlAttr{"linkPwrMgmt" + suffix, oo[bv(s.LinkStatePowerManagement)]})
	*props = append(*props, xmlAttr{"adaptive" + suffix, oo[bv(s.AdaptiveDisplay)]})
	*props = append(*props, xmlAttr{"lowBatteryNot" + suffix, oo[bv(s.LowBatteryNotification)]})
	for _, e := range []struct {
		attr string
		v    *string
	}{{"lidClose", s.WhenLidClosed}, {"pbAction", s.WhenPowerButtonPressed}, {"strtMenuAction", s.WhenStartMenuPowerAction}, {"critBatAction", s.CriticalBatteryAction}, {"lowBatteryAction", s.LowBatteryAction}} {
		if err := emitAct(e.attr, e.v, "DO_NOTHING"); err != nil {
			return err
		}
	}
	emitS("procStateMin", s.MinProcessorStatePercent, "5")
	emitS("procStateMax", s.MaxProcessorStatePercent, "100")
	emitS("lowBatteryLvl", s.LowBatteryLevelPercent, "10")
	emitS("critBatteryLvl", s.CriticalBatteryLevelPct, "5")
	return nil
}

// RenderPowerOptionsXML renders Machine\Preferences\PowerOptions\PowerOptions.xml from the typed model,
// faithful to [MS-GPPREF] GlobalPowerOptions/PowerScheme/GlobalPowerOptionsV2. Returns nil when empty.
func RenderPowerOptionsXML(gpoGUID string, items []PowerOptionPref) ([]byte, error) {
	if len(items) == 0 {
		return nil, nil
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString(`<PowerOptions clsid="` + powerOuterCLSID + `">` + "\n")
	for i, pw := range items {
		action, err := normAction(pw.Action)
		if err != nil {
			return nil, err
		}
		props := []xmlAttr{{"action", action}}
		addS := func(attr string, v *string) {
			if v != nil {
				props = append(props, xmlAttr{attr, *v})
			}
		}
		addB := func(attr string, v *bool) {
			if v != nil {
				props = append(props, xmlAttr{attr, b1(v, false)})
			}
		}
		var innerName, innerCLSID, name string
		switch strings.ToLower(strings.TrimSpace(pw.Kind)) {
		case "globaloptions":
			innerName, innerCLSID, name = "GlobalPowerOptions", globalPowerInnerCLSID, orDefault(pw.Name, "Power Options")
			if pw.WhenLidClosed != nil {
				if !globalLidActions[*pw.WhenLidClosed] {
					return nil, fmt.Errorf("power globalOptions: whenLidClosed %q invalid (DO_NOTHING|STAND_BY|HIBERNATE)", *pw.WhenLidClosed)
				}
				props = append(props, xmlAttr{"closeLid", *pw.WhenLidClosed})
			}
			for _, e := range []struct {
				attr string
				v    *string
			}{{"pressPowerBtn", pw.WhenPowerButtonPressed}, {"pressSleepBtn", pw.WhenSleepButtonPressed}} {
				if e.v != nil {
					if !globalBtnActions[*e.v] {
						return nil, fmt.Errorf("power globalOptions: %s %q invalid (DO_NOTHING|STAND_BY|HIBERNATE|ASK_ME|SHUTDOWN)", e.attr, *e.v)
					}
					props = append(props, xmlAttr{e.attr, *e.v})
				}
			}
			addB("showIcon", pw.ShowPowerIcon)
			addB("promptPassword", pw.PromptForPasswordOnResume)
			addB("enableHibernation", pw.EnableHibernation)
		case "scheme":
			if strings.TrimSpace(pw.Name) == "" {
				return nil, fmt.Errorf("power scheme: name is required")
			}
			innerName, innerCLSID, name = "PowerScheme", powerSchemeInnerCLSID, pw.Name
			props = append(props, xmlAttr{"name", pw.Name})
			addB("default", pw.Default)
			addS("monitorAc", pw.MonitorOffHoursAC)
			addS("monitorDc", pw.MonitorOffHoursOnBattery)
			addS("hardDiskAc", pw.DiskOffHoursAC)
			addS("hardDiskDc", pw.DiskOffHoursOnBattery)
			addS("standbyAc", pw.StandbyHoursAC)
			addS("standbyDc", pw.StandbyHoursOnBattery)
			addS("hibernateAc", pw.HibernateHoursAC)
			addS("hibernateDc", pw.HibernateHoursOnBattery)
		case "plan":
			if strings.TrimSpace(pw.Name) == "" {
				return nil, fmt.Errorf("power plan: name is required")
			}
			innerName, innerCLSID, name = "GlobalPowerOptionsV2", powerPlanInnerCLSID, pw.Name
			props = append(props, xmlAttr{"name", pw.Name})
			// nameGuid and default are required by the GPMC report generator for a power plan (a plan missing
			// them crashes the Settings report with a NullReferenceException). A power plan is identified by its
			// GUID; derive a stable one from the plan name when the user did not supply one.
			planGUID := stableUID(gpoGUID, "powerplan", pw.Name)
			if pw.NameGuid != nil && strings.TrimSpace(*pw.NameGuid) != "" {
				planGUID = *pw.NameGuid
			}
			props = append(props, xmlAttr{"nameGuid", planGUID}, xmlAttr{"default", b1(pw.Default, false)})
			if err := appendPlanSide(&props, pw.OnAC, "AC", pw.Name); err != nil {
				return nil, err
			}
			if err := appendPlanSide(&props, pw.OnBattery, "DC", pw.Name); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("power option: kind must be globalOptions, scheme, or plan, got %q", pw.Kind)
		}
		it := prefItem{name: name, action: action, uid: stableUID(gpoGUID, "power", innerName, name, fmt.Sprint(i)), props: props, ilt: pw.ILT, common: pw.Common}
		if err := writePrefItem(&sb, innerName, innerCLSID, it); err != nil {
			return nil, err
		}
	}
	sb.WriteString("</PowerOptions>\n")
	return []byte(sb.String()), nil
}

// StartMenuPref is the typed GPP "Start Menu" item. Kind selects the inner element: "vista" (Windows
// Vista+ Start menu, the default) or "xp" (classic Windows XP Start menu). Both share one attribute
// namespace [MS-GPPREF 2.2.1.21.3]. User-scope. A nil field is left unset.
type StartMenuPref struct {
	Kind   string `json:"kind,omitempty"`   // "vista" (default) or "xp"
	Name   string `json:"name,omitempty"`   // item name
	Action string `json:"action,omitempty"` // C|R|U|D (default U)

	MinMFU *int `json:"minMFU,omitempty"` // 0..30, number of most-frequently-used programs

	// Booleans (0/1):
	LargeMFUIcons        *bool `json:"largeMFUIcons,omitempty"`
	AutoCascade          *bool `json:"autoCascade,omitempty"`
	NotifyNewApps        *bool `json:"notifyNewApps,omitempty"`
	EnableDragDrop       *bool `json:"enableDragDrop,omitempty"`
	ShowFavorites        *bool `json:"showFavorites,omitempty"`
	ShowHelp             *bool `json:"showHelp,omitempty"`
	ShowNetPlaces        *bool `json:"showNetPlaces,omitempty"`
	ShowPrinters         *bool `json:"showPrinters,omitempty"`
	ShowRun              *bool `json:"showRun,omitempty"`
	ScrollPrograms       *bool `json:"scrollPrograms,omitempty"`
	ShowSearch           *bool `json:"showSearch,omitempty"`
	ClearStartDocsList   *bool `json:"clearStartDocsList,omitempty"`
	ConnectTo            *bool `json:"connectTo,omitempty"`
	DefaultPrograms      *bool `json:"defaultPrograms,omitempty"`
	TrackProgs           *bool `json:"trackProgs,omitempty"`
	UseLargeIcons        *bool `json:"useLargeIcons,omitempty"`
	RunCommand           *bool `json:"runCommand,omitempty"`
	HighlightNew         *bool `json:"highlightNew,omitempty"`
	EnableContextMenu    *bool `json:"enableContextMenu,omitempty"`
	OpenSubMenus         *bool `json:"openSubMenus,omitempty"`
	SearchFavorites      *bool `json:"searchFavorites,omitempty"`
	SearchPrograms       *bool `json:"searchPrograms,omitempty"`
	SearchCommunications *bool `json:"searchCommunications,omitempty"`
	SortAllPrograms      *bool `json:"sortAllPrograms,omitempty"`
	// Classic (XP) sub-settings:
	CShowLogoff                *bool `json:"cShowLogoff,omitempty"`
	CShowRun                   *bool `json:"cShowRun,omitempty"`
	CEnableDragDrop            *bool `json:"cEnableDragDrop,omitempty"`
	CCascadeControlPanel       *bool `json:"cCascadeControlPanel,omitempty"`
	CCascadeMyDocuments        *bool `json:"cCascadeMyDocuments,omitempty"`
	CCascadeMyPictures         *bool `json:"cCascadeMyPictures,omitempty"`
	CCascadeNetworkConnections *bool `json:"cCascadeNetworkConnections,omitempty"`
	CCascadePrinters           *bool `json:"cCascadePrinters,omitempty"`
	CScrollPrograms            *bool `json:"cScrollPrograms,omitempty"`
	CPersonalized              *bool `json:"cPersonalized,omitempty"`
	CSmallIcons                *bool `json:"cSmallIcons,omitempty"`
	CShowFavorites             *bool `json:"cShowFavorites,omitempty"`
	CShowAdminTools            *bool `json:"cShowAdminTools,omitempty"`

	// LINK | MENU | HIDE:
	ShowControlPanel   *string `json:"showControlPanel,omitempty"`
	StartMenuFavorites *string `json:"startMenuFavorites,omitempty"`
	ShowMyComputer     *string `json:"showMyComputer,omitempty"`
	ShowMyDocs         *string `json:"showMyDocs,omitempty"`
	ShowMyMusic        *string `json:"showMyMusic,omitempty"`
	ShowMyPics         *string `json:"showMyPics,omitempty"`
	ShowNetConn        *string `json:"showNetConn,omitempty"`
	ShowRecentDocs     *string `json:"showRecentDocs,omitempty"`
	ShowGames          *string `json:"showGames,omitempty"`
	PersonalFolders    *string `json:"personalFolders,omitempty"`

	// SearchFiles: NOSEARCH | INDEX | USER.
	SearchFiles *string `json:"searchFiles,omitempty"`
	// SystemAdmin: NONE | ALLSTART | ALL.
	SystemAdmin *string `json:"systemAdmin,omitempty"`

	ILT    *FilterSet `json:"ilt,omitempty"`
	Common *Common    `json:"common,omitempty"`
}

const (
	startMenuOuterCLSID      = "{4C4059E4-2F6E-4630-9CB8-5D9A89252C3B}"
	startMenuXpInnerCLSID    = "{F722CC65-E38A-496b-BA76-49EBF9571415}"
	startMenuVistaInnerCLSID = "{8B03851A-1210-4621-80B6-C334A4F1C941}"
)

var (
	linkMenuHide    = map[string]bool{"LINK": true, "MENU": true, "HIDE": true}
	searchFilesEnum = map[string]bool{"NOSEARCH": true, "INDEX": true, "USER": true}
	systemAdminEnum = map[string]bool{"NONE": true, "ALLSTART": true, "ALL": true}
)

// RenderStartMenuXML renders User\Preferences\StartMenuTaskbar\StartMenuTaskbar.xml from the typed model,
// faithful to [MS-GPPREF] StartMenu / StartMenuVista. Returns nil when empty.
func RenderStartMenuXML(gpoGUID string, items []StartMenuPref) ([]byte, error) {
	if len(items) == 0 {
		return nil, nil
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString(`<StartMenuTaskbar clsid="` + startMenuOuterCLSID + `">` + "\n")
	for i, sm := range items {
		action, err := normAction(sm.Action)
		if err != nil {
			return nil, err
		}
		var innerName, innerCLSID string
		switch strings.ToLower(strings.TrimSpace(sm.Kind)) {
		case "", "vista":
			innerName, innerCLSID = "StartMenuVista", startMenuVistaInnerCLSID
		case "xp":
			innerName, innerCLSID = "StartMenu", startMenuXpInnerCLSID
		default:
			return nil, fmt.Errorf("start menu %q: kind must be vista or xp, got %q", sm.Name, sm.Kind)
		}
		name := orDefault(sm.Name, "Start Menu")
		props := []xmlAttr{{"action", action}}
		if sm.MinMFU != nil {
			if *sm.MinMFU < 0 || *sm.MinMFU > 30 {
				return nil, fmt.Errorf("start menu %q: minMFU %d out of range (0-30)", name, *sm.MinMFU)
			}
			props = append(props, xmlAttr{"minMFU", strconv.Itoa(*sm.MinMFU)})
		}
		for _, e := range []struct {
			attr string
			v    *bool
		}{
			{"largeMFUIcons", sm.LargeMFUIcons}, {"autoCascade", sm.AutoCascade}, {"notifyNewApps", sm.NotifyNewApps},
			{"enableDragDrop", sm.EnableDragDrop}, {"showFavorites", sm.ShowFavorites}, {"showHelp", sm.ShowHelp},
			{"showNetPlaces", sm.ShowNetPlaces}, {"showPrinters", sm.ShowPrinters}, {"showRun", sm.ShowRun},
			{"scrollPrograms", sm.ScrollPrograms}, {"showSearch", sm.ShowSearch}, {"clearStartDocsList", sm.ClearStartDocsList},
			{"connectTo", sm.ConnectTo}, {"defaultPrograms", sm.DefaultPrograms}, {"trackProgs", sm.TrackProgs},
			{"useLargeIcons", sm.UseLargeIcons}, {"runCommand", sm.RunCommand}, {"highlightNew", sm.HighlightNew},
			{"enableContextMenu", sm.EnableContextMenu}, {"openSubMenus", sm.OpenSubMenus}, {"searchFavorites", sm.SearchFavorites},
			{"searchPrograms", sm.SearchPrograms}, {"searchCommunications", sm.SearchCommunications}, {"sortAllPrograms", sm.SortAllPrograms},
			{"cShowLogoff", sm.CShowLogoff}, {"cShowRun", sm.CShowRun}, {"cEnableDragDrop", sm.CEnableDragDrop},
			{"cCascadeControlPanel", sm.CCascadeControlPanel}, {"cCascadeMyDocuments", sm.CCascadeMyDocuments},
			{"cCascadeMyPictures", sm.CCascadeMyPictures}, {"cCascadeNetworkConnections", sm.CCascadeNetworkConnections},
			{"cCascadePrinters", sm.CCascadePrinters}, {"cScrollPrograms", sm.CScrollPrograms}, {"cPersonalized", sm.CPersonalized},
			{"cSmallIcons", sm.CSmallIcons}, {"cShowFavorites", sm.CShowFavorites}, {"cShowAdminTools", sm.CShowAdminTools},
		} {
			if e.v != nil {
				props = append(props, xmlAttr{e.attr, b1(e.v, false)})
			}
		}
		for _, e := range []struct {
			attr string
			v    *string
		}{
			{"showControlPanel", sm.ShowControlPanel}, {"startMenuFavorites", sm.StartMenuFavorites}, {"showMyComputer", sm.ShowMyComputer},
			{"showMyDocs", sm.ShowMyDocs}, {"showMyMusic", sm.ShowMyMusic}, {"showMyPics", sm.ShowMyPics},
			{"showNetConn", sm.ShowNetConn}, {"showRecentDocs", sm.ShowRecentDocs}, {"showGames", sm.ShowGames},
			{"personalFolders", sm.PersonalFolders},
		} {
			if e.v != nil {
				if !linkMenuHide[*e.v] {
					return nil, fmt.Errorf("start menu %q: %s %q invalid (LINK|MENU|HIDE)", name, e.attr, *e.v)
				}
				props = append(props, xmlAttr{e.attr, *e.v})
			}
		}
		if sm.SearchFiles != nil {
			if !searchFilesEnum[*sm.SearchFiles] {
				return nil, fmt.Errorf("start menu %q: searchFiles %q invalid (NOSEARCH|INDEX|USER)", name, *sm.SearchFiles)
			}
			props = append(props, xmlAttr{"searchFiles", *sm.SearchFiles})
		}
		if sm.SystemAdmin != nil {
			if !systemAdminEnum[*sm.SystemAdmin] {
				return nil, fmt.Errorf("start menu %q: systemAdmin %q invalid (NONE|ALLSTART|ALL)", name, *sm.SystemAdmin)
			}
			props = append(props, xmlAttr{"systemAdmin", *sm.SystemAdmin})
		}
		it := prefItem{name: name, action: action, uid: stableUID(gpoGUID, "startmenu", innerName, name, fmt.Sprint(i)), props: props, ilt: sm.ILT, common: sm.Common}
		if err := writePrefItem(&sb, innerName, innerCLSID, it); err != nil {
			return nil, err
		}
	}
	sb.WriteString("</StartMenuTaskbar>\n")
	return []byte(sb.String()), nil
}

// RenderPreferences renders every preference type present in the model into its SYSVOL file + CSE descriptor.
func RenderPreferences(gpoGUID string, p *Preferences) ([]RenderedPreference, error) {
	if p == nil {
		return nil, nil
	}
	var out []RenderedPreference
	if len(p.DriveMaps) > 0 {
		x, err := RenderDrivesXML(gpoGUID, p.DriveMaps)
		if err != nil {
			return nil, err
		}
		out = append(out, RenderedPreference{
			RelPath: "User/Preferences/Drives/Drives.xml", Content: x, Class: "user",
			CSEAttr: "gPCUserExtensionNames", CSEGUID: driveMapsCSEGUID, CSEGroup: DriveMapsUserExtension(),
		})
	}
	if len(p.LocalGroups) > 0 {
		x, err := RenderGroupsXML(gpoGUID, p.LocalGroups)
		if err != nil {
			return nil, err
		}
		out = append(out, RenderedPreference{
			RelPath: "Machine/Preferences/Groups/Groups.xml", Content: x, Class: "machine",
			CSEAttr: "gPCMachineExtensionNames", CSEGUID: localGroupsCSEGUID, CSEGroup: LocalGroupsExtension(),
		})
	}
	if len(p.FolderOptions) > 0 || len(p.FileTypes) > 0 || len(p.OpenWith) > 0 {
		x, err := RenderFolderOptionsXML(gpoGUID, p.FolderOptions, p.FileTypes, p.OpenWith)
		if err != nil {
			return nil, err
		}
		out = append(out, RenderedPreference{
			RelPath: "User/Preferences/FolderOptions/FolderOptions.xml", Content: x, Class: "user",
			CSEAttr: "gPCUserExtensionNames", CSEGUID: folderOptCSEGUID, CSEGroup: cseGroup(folderOptCSEGUID, folderOptToolGUID),
		})
	}
	if len(p.RegionalOptions) > 0 {
		x, err := RenderRegionalOptionsXML(gpoGUID, p.RegionalOptions)
		if err != nil {
			return nil, err
		}
		out = append(out, RenderedPreference{
			RelPath: "User/Preferences/RegionalOptions/RegionalOptions.xml", Content: x, Class: "user",
			CSEAttr: "gPCUserExtensionNames", CSEGUID: regionalCSEGUID, CSEGroup: cseGroup(regionalCSEGUID, regionalToolGUID),
		})
	}
	if len(p.NetworkOptions) > 0 {
		x, err := RenderNetworkOptionsXML(gpoGUID, p.NetworkOptions)
		if err != nil {
			return nil, err
		}
		out = append(out, RenderedPreference{
			RelPath: "User/Preferences/NetworkOptions/NetworkOptions.xml", Content: x, Class: "user",
			CSEAttr: "gPCUserExtensionNames", CSEGUID: netOptCSEGUID, CSEGroup: cseGroup(netOptCSEGUID, netOptToolGUID),
		})
	}
	if len(p.PowerOptions) > 0 {
		x, err := RenderPowerOptionsXML(gpoGUID, p.PowerOptions)
		if err != nil {
			return nil, err
		}
		out = append(out, RenderedPreference{
			RelPath: "Machine/Preferences/PowerOptions/PowerOptions.xml", Content: x, Class: "machine",
			CSEAttr: "gPCMachineExtensionNames", CSEGUID: powerCSEGUID, CSEGroup: cseGroup(powerCSEGUID, powerToolGUID),
		})
	}
	if len(p.StartMenu) > 0 {
		x, err := RenderStartMenuXML(gpoGUID, p.StartMenu)
		if err != nil {
			return nil, err
		}
		out = append(out, RenderedPreference{
			RelPath: "User/Preferences/StartMenuTaskbar/StartMenuTaskbar.xml", Content: x, Class: "user",
			CSEAttr: "gPCUserExtensionNames", CSEGUID: startMenuCSEGUID, CSEGroup: cseGroup(startMenuCSEGUID, startMenuToolGUID),
		})
	}
	// Registry and Shortcuts are per-item machine- OR user-scope: split by scope and emit up to one file per
	// scope, each registering the CSE in the matching gPC*ExtensionNames.
	for _, scope := range []string{"machine", "user"} {
		if reg := filterRegistryScope(p.RegistryItems, scope); len(reg) > 0 {
			x, err := RenderRegistryXML(gpoGUID, reg)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "Registry/Registry.xml", x, registryCSEGUID, cseGroup(registryCSEGUID, registryToolGUID)))
		}
		if sc := filterShortcutScope(p.Shortcuts, scope); len(sc) > 0 {
			x, err := RenderShortcutsXML(gpoGUID, sc)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "Shortcuts/Shortcuts.xml", x, shortcutsCSEGUID, cseGroup(shortcutsCSEGUID, shortcutsToolGUID)))
		}
		if ev := filterEnvScope(p.EnvVars, scope); len(ev) > 0 {
			x, err := RenderEnvironmentXML(gpoGUID, ev)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "EnvironmentVariables/EnvironmentVariables.xml", x, envCSEGUID, cseGroup(envCSEGUID, envToolGUID)))
		}
		if fl := filterFileScope(p.Files, scope); len(fl) > 0 {
			x, err := RenderFilesXML(gpoGUID, fl)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "Files/Files.xml", x, filesCSEGUID, cseGroup(filesCSEGUID, filesToolGUID)))
		}
		if fd := filterFolderScope(p.Folders, scope); len(fd) > 0 {
			x, err := RenderFoldersXML(gpoGUID, fd)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "Folders/Folders.xml", x, foldersCSEGUID, cseGroup(foldersCSEGUID, foldersToolGUID)))
		}
		if in := filterIniScope(p.IniFiles, scope); len(in) > 0 {
			x, err := RenderIniXML(gpoGUID, in)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "IniFiles/IniFiles.xml", x, iniCSEGUID, cseGroup(iniCSEGUID, iniToolGUID)))
		}
		if pr := filterPrinterScope(p.Printers, scope); len(pr) > 0 {
			x, err := RenderPrintersXML(gpoGUID, pr)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "Printers/Printers.xml", x, printersCSEGUID, cseGroup(printersCSEGUID, printersToolGUID)))
		}
		if st := filterTaskScope(p.ScheduledTasks, scope); len(st) > 0 {
			x, err := RenderScheduledTasksXML(gpoGUID, st)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "ScheduledTasks/ScheduledTasks.xml", x, schedTasksCSEGUID, cseGroup(schedTasksCSEGUID, schedTasksToolGUID)))
		}
		if ns := filterNetShareScope(p.NetworkShares, scope); len(ns) > 0 {
			x, err := RenderNetworkSharesXML(gpoGUID, ns)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "NetworkShares/NetworkShares.xml", x, netSharesCSEGUID, cseGroup(netSharesCSEGUID, netSharesToolGUID)))
		}
		if dv := filterDeviceScope(p.Devices, scope); len(dv) > 0 {
			x, err := RenderDevicesXML(gpoGUID, dv)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "Devices/Devices.xml", x, devicesCSEGUID, cseGroup(devicesCSEGUID, devicesToolGUID)))
		}
		if ds := filterDataSourceScope(p.DataSources, scope); len(ds) > 0 {
			x, err := RenderDataSourcesXML(gpoGUID, ds)
			if err != nil {
				return nil, err
			}
			out = append(out, scopedPref(scope, "DataSources/DataSources.xml", x, dataSourcesCSEGUID, cseGroup(dataSourcesCSEGUID, dataSourcesToolGUID)))
		}
	}
	if len(p.Services) > 0 {
		x, err := RenderServicesXML(gpoGUID, p.Services)
		if err != nil {
			return nil, err
		}
		out = append(out, scopedPref("machine", "Services/Services.xml", x, servicesCSEGUID, cseGroup(servicesCSEGUID, servicesToolGUID)))
	}
	return out, nil
}

// scopedPref builds a RenderedPreference for a machine- or user-scope type, placing the file under the right
// SYSVOL half and registering the CSE in the matching gPC*ExtensionNames.
func scopedPref(scope, relSuffix string, content []byte, cseGUID, group string) RenderedPreference {
	class, dir, attr := "machine", "Machine", "gPCMachineExtensionNames"
	if scope == "user" {
		class, dir, attr = "user", "User", "gPCUserExtensionNames"
	}
	return RenderedPreference{
		RelPath: dir + "/Preferences/" + relSuffix, Content: content, Class: class,
		CSEAttr: attr, CSEGUID: cseGUID, CSEGroup: group,
	}
}

// cseGroup renders the [{CSE}{tool}] inner group (without the outer []) for gPC*ExtensionNames.
func cseGroup(cse, tool string) string {
	return "{" + strings.Trim(cse, "{}") + "}" + "{" + strings.Trim(tool, "{}") + "}"
}

func filterRegistryScope(items []RegistryItem, scope string) []RegistryItem {
	var out []RegistryItem
	for _, it := range items {
		if normScope(it.Scope, "machine") == scope {
			out = append(out, it)
		}
	}
	return out
}

func filterShortcutScope(items []Shortcut, scope string) []Shortcut {
	var out []Shortcut
	for _, it := range items {
		if normScope(it.Scope, "user") == scope {
			out = append(out, it)
		}
	}
	return out
}

func filterEnvScope(items []EnvVar, scope string) []EnvVar {
	var out []EnvVar
	for _, it := range items {
		if normScope(it.Scope, "machine") == scope {
			out = append(out, it)
		}
	}
	return out
}

func filterFileScope(items []FileItem, scope string) []FileItem {
	var out []FileItem
	for _, it := range items {
		if normScope(it.Scope, "machine") == scope {
			out = append(out, it)
		}
	}
	return out
}

func filterFolderScope(items []FolderItem, scope string) []FolderItem {
	var out []FolderItem
	for _, it := range items {
		if normScope(it.Scope, "machine") == scope {
			out = append(out, it)
		}
	}
	return out
}

func filterIniScope(items []IniItem, scope string) []IniItem {
	var out []IniItem
	for _, it := range items {
		if normScope(it.Scope, "machine") == scope {
			out = append(out, it)
		}
	}
	return out
}

func filterPrinterScope(items []Printer, scope string) []Printer {
	var out []Printer
	for _, it := range items {
		if normScope(it.Scope, "user") == scope {
			out = append(out, it)
		}
	}
	return out
}

func filterTaskScope(items []ScheduledTask, scope string) []ScheduledTask {
	var out []ScheduledTask
	for _, it := range items {
		if normScope(it.Scope, "machine") == scope {
			out = append(out, it)
		}
	}
	return out
}

func filterNetShareScope(items []NetworkShare, scope string) []NetworkShare {
	var out []NetworkShare
	for _, it := range items {
		if normScope(it.Scope, "machine") == scope {
			out = append(out, it)
		}
	}
	return out
}

func filterDeviceScope(items []Device, scope string) []Device {
	var out []Device
	for _, it := range items {
		if normScope(it.Scope, "machine") == scope {
			out = append(out, it)
		}
	}
	return out
}

func filterDataSourceScope(items []DataSource, scope string) []DataSource {
	var out []DataSource
	for _, it := range items {
		if normScope(it.Scope, "user") == scope {
			out = append(out, it)
		}
	}
	return out
}

// normScope normalizes a Scope field to "machine" or "user"; empty takes def.
func normScope(s, def string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "machine", "computer":
		return "machine"
	case "user":
		return "user"
	default:
		return def
	}
}

// DriveMap models one Drive Maps item ([MS-GPPREF] §2.2.1.5 Drive/Properties).
type DriveMap struct {
	// Name is the GPMC display name of the item; defaults to "<letter>:".
	Name string `json:"name,omitempty"`
	// Action is Create, Replace, Update or Delete — C | R | U | D (default U).
	Action string `json:"action,omitempty"`
	// Path is the UNC share, e.g. \\fs\projets. Required for C/R/U.
	Path string `json:"path,omitempty"`
	// Letter is the drive letter (a single letter, no colon). With UseLetter=false it is the first letter of
	// the range to use (next free from there up).
	Letter string `json:"letter,omitempty"`
	// UseLetter: true (default) = map on exactly Letter; false = use the first available letter from Letter up.
	UseLetter *bool `json:"useLetter,omitempty"`
	// Label is the volume label shown in Explorer.
	Label string `json:"label,omitempty"`
	// Persistent: reconnect at logon (maps to the "Reconnect"/persistent flag). Default true.
	Persistent *bool `json:"persistent,omitempty"`
	// ThisDrive / AllDrives control visibility: NOCHANGE (default) | HIDE | SHOW.
	ThisDrive string `json:"thisDrive,omitempty"`
	AllDrives string `json:"allDrives,omitempty"`
	// UserName for connecting with alternate credentials (optional). The cpassword field of GPP is deliberately
	// NOT exposed: Microsoft's GPP password encryption is publicly broken (MS14-025); credentials belong to the
	// user's own Kerberos context, not a shared GPP secret.
	UserName string `json:"userName,omitempty"`
	// ILT is the optional Item-Level Targeting for this item.
	ILT    *FilterSet `json:"ilt,omitempty"`
	Common *Common    `json:"common,omitempty"`
}

// FilterSet is the ordered list of targeting filters ([MS-GPPREF] §2.2.1.22). The engine renders <Filters>
// wrapping the sequence; every item combines with the previous via its Or flag, optionally negated by Not.
type FilterSet struct {
	Filters []Filter `json:"filters"`
}

// Filter is a generic ILT element. Type is the MS-GPPREF filter name without the "Filter" prefix (e.g.
// "Group", "Computer", "OrgUnit", "Os", "IpRange", "Ldap", "Wmi", "Registry", "File", "Collection"). Attrs
// are the element's own attributes using the spec's exact attribute names (e.g. {"name":"CORP\\ingenieurs"}
// for Group). A generic model covers ALL ~25 filter types uniformly — the renderer only maps Type to the
// element name and emits Attrs verbatim; no per-type Go struct needed. Collection nests via Children.
type Filter struct {
	Type     string            `json:"type"`
	Or       bool              `json:"or,omitempty"`  // false => bool="AND" (default), true => bool="OR"
	Not      bool              `json:"not,omitempty"` // true => not="1"
	Attrs    map[string]string `json:"attrs,omitempty"`
	Children []Filter          `json:"children,omitempty"` // Collection only
}

// validFilterTypes is the set of MS-GPPREF §2.2.1.22 filter element names (without the "Filter" prefix).
// Used to reject an unknown type at render time rather than emit a bogus element Windows would ignore.
var validFilterTypes = map[string]bool{
	"Collection": true, "Computer": true, "Cpu": true, "Date": true, "Disk": true, "Dun": true,
	"Domain": true, "Variable": true, "File": true, "Group": true, "IpRange": true, "Language": true,
	"Ldap": true, "MacRange": true, "Msi": true, "Os": true, "OrgUnit": true, "Pcmcia": true,
	"Portable": true, "ProcMode": true, "Ram": true, "Registry": true, "RunOnce": true, "Site": true,
	"Terminal": true, "Time": true, "User": true, "Wmi": true, "Battery": true,
}

// ParsePreferences unmarshals the ConfigMap JSON model, rejecting unknown fields so a typo surfaces instead
// of silently rendering nothing.
func ParsePreferences(raw []byte) (*Preferences, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var p Preferences
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("preferences model: %w", err)
	}
	return &p, nil
}

// boolAttr renders an MS-GPPREF boolean attribute value.
func b1(v *bool, def bool) string {
	if v != nil {
		if *v {
			return "1"
		}
		return "0"
	}
	if def {
		return "1"
	}
	return "0"
}

// stableUID derives a deterministic UUIDv5 ({UPPER}) from the GPO GUID and the item's identity, so re-renders
// are byte-identical (no version churn) while staying unique per item.
func stableUID(parts ...string) string {
	h := sha1.Sum([]byte(strings.Join(parts, "\x00")))
	var b [16]byte
	copy(b[:], h[:16])
	b[6] = (b[6] & 0x0f) | 0x50 // version 5
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("{%08X-%04X-%04X-%04X-%012X}",
		binary.BigEndian.Uint32(b[0:4]), binary.BigEndian.Uint16(b[4:6]), binary.BigEndian.Uint16(b[6:8]),
		binary.BigEndian.Uint16(b[8:10]), b[10:16])
}

// xmlElem is a minimal generic XML element the engine marshals for filters (attributes in declared order,
// optional children). encoding/xml sorts nothing and preserves our attr slice order, which we keep stable.
type xmlAttr struct{ Name, Value string }

func escAttr(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	// xml.EscapeText escapes for text nodes; quotes matter in attributes.
	return strings.ReplaceAll(b.String(), `"`, "&quot;")
}

func writeElem(sb *strings.Builder, indent, name string, attrs []xmlAttr, body func()) {
	sb.WriteString(indent + "<" + name)
	for _, a := range attrs {
		sb.WriteString(" " + a.Name + `="` + escAttr(a.Value) + `"`)
	}
	if body == nil {
		sb.WriteString("/>\n")
		return
	}
	sb.WriteString(">\n")
	body()
	sb.WriteString(indent + "</" + name + ">\n")
}

// renderFilters renders the <Filters> block of an ILT set. Returns "" when empty. All filters are validated
// up front, so rendering itself is infallible.
func renderFilters(fs *FilterSet) (string, error) {
	const indent = "    "
	if fs == nil || len(fs.Filters) == 0 {
		return "", nil
	}
	for i := range fs.Filters {
		if err := validateFilter(fs.Filters[i]); err != nil {
			return "", err
		}
	}
	var sb strings.Builder
	sb.WriteString(indent + "<Filters>\n")
	for i := range fs.Filters {
		renderOneFilter(&sb, indent+"  ", fs.Filters[i])
	}
	sb.WriteString(indent + "</Filters>\n")
	return sb.String(), nil
}

func renderOneFilter(sb *strings.Builder, indent string, f Filter) {
	name := "Filter" + f.Type
	boolv := "AND"
	if f.Or {
		boolv = "OR"
	}
	notv := "0"
	if f.Not {
		notv = "1"
	}
	// Common IFilter attributes first (bool, not), then the type-specific attributes in sorted order for a
	// deterministic render.
	attrs := make([]xmlAttr, 0, 2+len(f.Attrs))
	attrs = append(attrs, xmlAttr{"bool", boolv}, xmlAttr{"not", notv})
	keys := make([]string, 0, len(f.Attrs))
	for k := range f.Attrs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		attrs = append(attrs, xmlAttr{k, f.Attrs[k]})
	}
	if f.Type == "Collection" {
		writeElem(sb, indent, name, attrs, func() {
			for i := range f.Children {
				renderOneFilter(sb, indent+"  ", f.Children[i])
			}
		})
		return
	}
	writeElem(sb, indent, name, attrs, nil)
}

func validateFilter(f Filter) error {
	if !validFilterTypes[f.Type] {
		return fmt.Errorf("unknown ILT filter type %q", f.Type)
	}
	for i := range f.Children {
		if err := validateFilter(f.Children[i]); err != nil {
			return err
		}
	}
	return nil
}

// imageForAction maps a Preferences action to the GPMC icon index (display-only).
func imageForAction(a string) string {
	switch a {
	case "C":
		return "0"
	case "D":
		return "3"
	case "R":
		return "1"
	default:
		return "2" // U (Update)
	}
}

// RenderDrivesXML renders User\Preferences\Drives\Drives.xml for the given drive maps, faithful to
// [MS-GPPREF] §2.2.1.5. gpoGUID seeds the per-item stable uid. Returns nil when there are no drive maps.
func RenderDrivesXML(gpoGUID string, drives []DriveMap) ([]byte, error) {
	if len(drives) == 0 {
		return nil, nil
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString(`<Drives clsid="` + drivesOuterCLSID + `">` + "\n")
	for _, d := range drives {
		action := strings.ToUpper(strings.TrimSpace(d.Action))
		if action == "" {
			action = "U"
		}
		if action != "C" && action != "R" && action != "U" && action != "D" {
			return nil, fmt.Errorf("drive map action %q: want C|R|U|D", d.Action)
		}
		letter := strings.TrimRight(strings.ToUpper(d.Letter), ":")
		name := d.Name
		if name == "" && letter != "" {
			name = letter + ":"
		}
		driveUID := stableUID(gpoGUID, "drive", letter, d.Path, name)
		item := make([]xmlAttr, 0, 7)
		item = append(item,
			xmlAttr{"clsid", driveInnerCLSID},
			xmlAttr{"name", name},
			xmlAttr{"status", name},
			xmlAttr{"image", imageForAction(action)},
			xmlAttr{"changed", changedStamp},
			xmlAttr{"uid", driveUID},
		)
		item, bypass := commonInner(item, d.Common)
		item = append(item, xmlAttr{"bypassErrors", bypass})
		props := []xmlAttr{
			{"action", action},
			{"thisDrive", orDefault(strings.ToUpper(d.ThisDrive), "NOCHANGE")},
			{"allDrives", orDefault(strings.ToUpper(d.AllDrives), "NOCHANGE")},
			{"userName", d.UserName},
			{"path", d.Path},
			{"label", d.Label},
			{"persistent", b1(d.Persistent, true)},
			{"useLetter", b1(d.UseLetter, true)},
			{"letter", letter},
		}
		if err := validateVisibility(d.ThisDrive); err != nil {
			return nil, err
		}
		if err := validateVisibility(d.AllDrives); err != nil {
			return nil, err
		}
		filtersXML, err := renderFilters(withApplyOnce(d.ILT, d.Common, driveUID))
		if err != nil {
			return nil, err
		}
		writeElem(&sb, "  ", "Drive", item, func() {
			writeElem(&sb, "    ", "Properties", props, nil)
			sb.WriteString(filtersXML)
		})
	}
	sb.WriteString("</Drives>\n")
	return []byte(sb.String()), nil
}

func validateVisibility(v string) error {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "", "NOCHANGE", "HIDE", "SHOW":
		return nil
	default:
		return fmt.Errorf("drive visibility %q: want NOCHANGE|HIDE|SHOW", v)
	}
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// DriveMapsUserExtension is the gPCUserExtensionNames group for the Drive Maps CSE: [{CSE}{tool}].
func DriveMapsUserExtension() string {
	return "{" + strings.Trim(driveMapsCSEGUID, "{}") + "}" + "{" + strings.Trim(driveMapsToolGUID, "{}") + "}"
}

// LocalGroupsExtension is the gPCMachineExtensionNames group for the Local Users and Groups CSE.
func LocalGroupsExtension() string {
	return "{" + strings.Trim(localGroupsCSEGUID, "{}") + "}" + "{" + strings.Trim(localGroupsToolGUID, "{}") + "}"
}

// builtinGroupSIDs maps the GPMC display tokens of the built-in local groups to their well-known SIDs.
// The Local Users and Groups CSE identifies a built-in group by its SID, not its display name: given a
// token like "Administrators (built-in)" without a groupSid it treats the token as a literal group name,
// finds no such group, and silently no-ops (the Group carries bypassErrors="1"). GPMC always writes the
// groupSid for these; we do the same when the caller gives a built-in token without an explicit SID.
var builtinGroupSIDs = map[string]string{
	"administrators (built-in)":                  "S-1-5-32-544",
	"users (built-in)":                           "S-1-5-32-545",
	"guests (built-in)":                          "S-1-5-32-546",
	"power users (built-in)":                     "S-1-5-32-547",
	"account operators (built-in)":               "S-1-5-32-548",
	"server operators (built-in)":                "S-1-5-32-549",
	"print operators (built-in)":                 "S-1-5-32-550",
	"backup operators (built-in)":                "S-1-5-32-551",
	"replicator (built-in)":                      "S-1-5-32-552",
	"remote desktop users (built-in)":            "S-1-5-32-555",
	"network configuration operators (built-in)": "S-1-5-32-556",
	"performance monitor users (built-in)":       "S-1-5-32-558",
	"performance log users (built-in)":           "S-1-5-32-559",
	"distributed com users (built-in)":           "S-1-5-32-562",
	"remote management users (built-in)":         "S-1-5-32-580",
}

// builtinGroupSID returns the well-known SID of a built-in local group given by its GPMC display token
// (e.g. "Administrators (built-in)" → S-1-5-32-544), or "" if the name is not a recognized built-in token.
func builtinGroupSID(groupName string) string {
	return builtinGroupSIDs[strings.ToLower(strings.TrimSpace(groupName))]
}

// RenderGroupsXML renders Machine\Preferences\Groups\Groups.xml for local-group membership management,
// faithful to [MS-GPPREF] §2.2.1.11. Returns nil when there are no groups.
func RenderGroupsXML(gpoGUID string, groups []LocalGroup) ([]byte, error) {
	if len(groups) == 0 {
		return nil, nil
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString(`<Groups clsid="` + groupsOuterCLSID + `">` + "\n")
	for _, g := range groups {
		action := strings.ToUpper(strings.TrimSpace(g.Action))
		if action == "" {
			action = "U"
		}
		if action != "C" && action != "R" && action != "U" && action != "D" {
			return nil, fmt.Errorf("local group action %q: want C|R|U|D", g.Action)
		}
		if g.GroupName == "" && g.GroupSid == "" {
			return nil, fmt.Errorf("local group: groupName or groupSid is required")
		}
		name := g.GroupName
		if name == "" {
			name = g.GroupSid
		}
		// Resolve a built-in group token (e.g. "Administrators (built-in)") to its well-known SID when the
		// caller did not give one, so the CSE can actually find the group (see builtinGroupSIDs).
		gsid := g.GroupSid
		if gsid == "" {
			gsid = builtinGroupSID(g.GroupName)
		}
		groupUID := stableUID(gpoGUID, "group", g.GroupName, g.GroupSid)
		item := make([]xmlAttr, 0, 6)
		item = append(item,
			xmlAttr{"clsid", groupInnerCLSID},
			xmlAttr{"name", name},
			xmlAttr{"image", imageForAction(action)},
			xmlAttr{"changed", changedStamp},
			xmlAttr{"uid", groupUID},
		)
		item, bypass := commonInner(item, g.Common)
		item = append(item, xmlAttr{"bypassErrors", bypass})
		props := []xmlAttr{
			{"action", action},
			{"newName", g.NewName},
			{"description", g.Description},
			{"groupName", g.GroupName},
		}
		if gsid != "" {
			props = append(props, xmlAttr{"groupSid", gsid})
		}
		props = append(props,
			xmlAttr{"deleteAllUsers", b1(g.DeleteAllUsers, false)},
			xmlAttr{"deleteAllGroups", b1(g.DeleteAllGroups, false)})
		members := g.Members
		filtersXML, err := renderFilters(withApplyOnce(g.ILT, g.Common, groupUID))
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if m.Name == "" && m.Sid == "" {
				return nil, fmt.Errorf("local group %q member: name or sid is required", name)
			}
			if a := strings.ToUpper(strings.TrimSpace(m.Action)); a != "" && a != "ADD" && a != "REMOVE" {
				return nil, fmt.Errorf("local group member action %q: want ADD|REMOVE", m.Action)
			}
		}
		writeElem(&sb, "  ", "Group", item, func() {
			writeElem(&sb, "    ", "Properties", props, func() {
				sb.WriteString("      <Members>\n")
				for _, m := range members {
					ma := strings.ToUpper(strings.TrimSpace(m.Action))
					if ma == "" {
						ma = "ADD"
					}
					matts := []xmlAttr{{"name", m.Name}, {"action", ma}}
					if m.Sid != "" {
						matts = append(matts, xmlAttr{"sid", m.Sid})
					}
					writeElem(&sb, "        ", "Member", matts, nil)
				}
				sb.WriteString("      </Members>\n")
			})
			sb.WriteString(filtersXML)
		})
	}
	sb.WriteString("</Groups>\n")
	return []byte(sb.String()), nil
}

// Common models the GPP "Common" tab ([MS-GPPREF] §2.2.1.1), shared by every preference item. Each option
// maps to an inner-element attribute (or, for ApplyOnce, a FilterRunOnce). A nil field is left at its GPME
// default. It is exposed to users as a nested "common" object, mirroring the tab in GPME/RSAT.
type Common struct {
	// RemoveWhenNoLongerApplied → removePolicy: delete the setting when the GPO stops applying (the only
	// clean way to undo a preference).
	RemoveWhenNoLongerApplied *bool `json:"removeWhenNoLongerApplied,omitempty"`
	// RunInUserContext → userContext: apply in the logged-on user's security context (user-scope items).
	RunInUserContext *bool `json:"runInUserContext,omitempty"`
	// StopProcessingOnError → bypassErrors inverted: when true, stop processing this extension's items on
	// error (bypassErrors="0"); default/false continues (bypassErrors="1").
	StopProcessingOnError *bool `json:"stopProcessingOnError,omitempty"`
	// Description → desc: free-text note shown in GPMC.
	Description string `json:"description,omitempty"`
	// ApplyOnce → a FilterRunOnce: apply the item once per user/computer and do not reapply.
	ApplyOnce *bool `json:"applyOnce,omitempty"`
}

// commonInner appends the Common-tab inner-element attributes and returns the bypassErrors value to use.
// Shared by writePrefItem and the types that render their inner element directly (e.g. Local Groups).
func commonInner(attrs []xmlAttr, c *Common) ([]xmlAttr, string) {
	bypass := "1"
	if c == nil {
		return attrs, bypass
	}
	if c.StopProcessingOnError != nil && *c.StopProcessingOnError {
		bypass = "0"
	}
	if c.Description != "" {
		attrs = append(attrs, xmlAttr{"desc", c.Description})
	}
	if c.RunInUserContext != nil {
		attrs = append(attrs, xmlAttr{"userContext", b1(c.RunInUserContext, false)})
	}
	if c.RemoveWhenNoLongerApplied != nil {
		attrs = append(attrs, xmlAttr{"removePolicy", b1(c.RemoveWhenNoLongerApplied, false)})
	}
	return attrs, bypass
}

// withApplyOnce returns the item's filter set extended with a FilterRunOnce when Common.ApplyOnce is set,
// so "apply once and do not reapply" is honoured alongside any Item-Level Targeting.
func withApplyOnce(ilt *FilterSet, c *Common, uid string) *FilterSet {
	if c == nil || c.ApplyOnce == nil || !*c.ApplyOnce {
		return ilt
	}
	runOnce := Filter{Type: "RunOnce", Attrs: map[string]string{"id": stableUID(uid, "runonce")}}
	if ilt == nil {
		return &FilterSet{Filters: []Filter{runOnce}}
	}
	return &FilterSet{Filters: append(append([]Filter{}, ilt.Filters...), runOnce)}
}

// prefItem is one generic GPP item for renderPrefItems: the common inner-element identity plus the
// type-specific <Properties> attributes (in emit order), optional ILT, and the shared Common-tab options.
type prefItem struct {
	name   string
	action string // C|R|U|D for the image icon; "" => Update icon
	uid    string
	props  []xmlAttr
	ilt    *FilterSet
	common *Common
}

// renderPrefItems renders a full preference file: the <Outer clsid> wrapper and one <Inner clsid ...> per
// item, each carrying the common inner attributes ([MS-GPPREF] §2.2.1.1.3), a <Properties .../> leaf and an
// optional <Filters> (ILT). Shared by every type whose item is Properties-only (Registry, Shortcuts,
// Services, …); types with inner children (e.g. Local Groups <Members>) render directly.
func renderPrefItems(outerName, outerCLSID, innerName, innerCLSID string, items []prefItem) ([]byte, error) {
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString("<" + outerName + ` clsid="` + outerCLSID + `">` + "\n")
	for _, it := range items {
		if err := writePrefItem(&sb, innerName, innerCLSID, it); err != nil {
			return nil, err
		}
	}
	sb.WriteString("</" + outerName + ">\n")
	return []byte(sb.String()), nil
}

// writePrefItem writes one <Inner clsid ...><Properties/><Filters/></Inner>. Factored out so a type whose
// outer collection holds several DIFFERENT inner elements (e.g. Printers: SharedPrinter/PortPrinter/
// LocalPrinter) can emit each with its own element name and CLSID into one file.
func writePrefItem(sb *strings.Builder, innerName, innerCLSID string, it prefItem) error {
	inner := make([]xmlAttr, 0, 7)
	inner = append(inner,
		xmlAttr{"clsid", innerCLSID},
		xmlAttr{"name", it.name},
		xmlAttr{"status", it.name},
		xmlAttr{"image", imageForAction(it.action)},
		xmlAttr{"changed", changedStamp},
		xmlAttr{"uid", it.uid},
	)
	inner, bypass := commonInner(inner, it.common)
	inner = append(inner, xmlAttr{"bypassErrors", bypass})
	filtersXML, err := renderFilters(withApplyOnce(it.ilt, it.common, it.uid))
	if err != nil {
		return err
	}
	writeElem(sb, "  ", innerName, inner, func() {
		writeElem(sb, "    ", "Properties", it.props, nil)
		sb.WriteString(filtersXML)
	})
	return nil
}

// normAction validates and defaults a C|R|U|D action.
func normAction(a string) (string, error) {
	s := strings.ToUpper(strings.TrimSpace(a))
	if s == "" {
		s = "U"
	}
	if s != "C" && s != "R" && s != "U" && s != "D" {
		return "", fmt.Errorf("action %q: want C|R|U|D", a)
	}
	return s, nil
}

func lastSeg(s string) string {
	if _, after, ok := strings.CutLast(s, `\`); ok {
		return after
	}
	return s
}

// RegistryItem models one Registry preference value or key ([MS-GPPREF] §2.2.1.17). Machine- or user-scope
// via Scope. Collection grouping and bitfield SubProp are not yet modelled (flat values/keys only).
type RegistryItem struct {
	Scope           string     `json:"scope,omitempty"`           // "machine" (default) or "user"
	Action          string     `json:"action,omitempty"`          // C|R|U|D (default U)
	Hive            string     `json:"hive,omitempty"`            // HKLM|HKCU|HKCR|HKU|HKCC or full HKEY_* (default per scope)
	Key             string     `json:"key,omitempty"`             // key path, no hive, no leading/trailing slash (required)
	Name            string     `json:"name,omitempty"`            // value name; empty = configure the key only
	SetDefaultValue *bool      `json:"setDefaultValue,omitempty"` // default=1: set the key's (Default) unnamed value
	Type            string     `json:"type,omitempty"`            // REG_SZ|REG_EXPAND_SZ|REG_MULTI_SZ|REG_DWORD|REG_QWORD|REG_BINARY
	Value           string     `json:"value,omitempty"`           // value data (for the chosen Type)
	DisplayDecimal  *bool      `json:"displayDecimal,omitempty"`
	Desc            string     `json:"desc,omitempty"`
	ILT             *FilterSet `json:"ilt,omitempty"`
	Common          *Common    `json:"common,omitempty"`
}

// RenderRegistryXML renders one Registry.xml (RegistrySettings) for the given items, faithful to
// [MS-GPPREF] §2.2.1.17. All items must share a scope (the caller splits by scope).
func RenderRegistryXML(gpoGUID string, items []RegistryItem) ([]byte, error) {
	if len(items) == 0 {
		return nil, nil
	}
	var pis []prefItem
	for _, it := range items {
		action, err := normAction(it.Action)
		if err != nil {
			return nil, err
		}
		scope := normScope(it.Scope, "machine")
		hive, err := normHive(it.Hive, scope)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(it.Key) == "" {
			return nil, fmt.Errorf("registry item: key is required")
		}
		key := strings.Trim(strings.ReplaceAll(it.Key, "/", `\`), `\`)
		if it.Type != "" {
			if err := validateRegType(it.Type); err != nil {
				return nil, err
			}
		}
		display := it.Name
		if display == "" {
			display = lastSeg(key)
		}
		props := []xmlAttr{{"action", action}}
		if it.DisplayDecimal != nil && *it.DisplayDecimal {
			props = append(props, xmlAttr{"displayDecimal", "1"})
		}
		props = append(props, xmlAttr{"hive", hive}, xmlAttr{"key", key}, xmlAttr{"name", it.Name})
		if it.SetDefaultValue != nil && *it.SetDefaultValue {
			props = append(props, xmlAttr{"default", "1"})
		}
		if it.Type != "" {
			props = append(props, xmlAttr{"type", strings.ToUpper(it.Type)}, xmlAttr{"value", it.Value})
		}
		if it.Desc != "" {
			props = append(props, xmlAttr{"desc", it.Desc})
		}
		pis = append(pis, prefItem{name: display, action: action, uid: stableUID(gpoGUID, "reg", scope, hive, key, it.Name), props: props, ilt: it.ILT, common: it.Common})
	}
	return renderPrefItems("RegistrySettings", registryOuterCLSID, "Registry", registryInnerCLSID, pis)
}

func normHive(h, scope string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(h)) {
	case "":
		if scope == "user" {
			return "HKEY_CURRENT_USER", nil
		}
		return "HKEY_LOCAL_MACHINE", nil
	case "HKLM", "HKEY_LOCAL_MACHINE":
		return "HKEY_LOCAL_MACHINE", nil
	case "HKCU", "HKEY_CURRENT_USER":
		return "HKEY_CURRENT_USER", nil
	case "HKCR", "HKEY_CLASSES_ROOT":
		return "HKEY_CLASSES_ROOT", nil
	case "HKU", "HKEY_USERS":
		return "HKEY_USERS", nil
	case "HKCC", "HKEY_CURRENT_CONFIG":
		return "HKEY_CURRENT_CONFIG", nil
	default:
		return "", fmt.Errorf("registry hive %q: want HKLM|HKCU|HKCR|HKU|HKCC or full HKEY_*", h)
	}
}

func validateRegType(t string) error {
	switch strings.ToUpper(strings.TrimSpace(t)) {
	case "REG_SZ", "REG_EXPAND_SZ", "REG_MULTI_SZ", "REG_DWORD", "REG_QWORD", "REG_BINARY", "REG_NONE":
		return nil
	default:
		return fmt.Errorf("registry type %q: want REG_SZ|REG_EXPAND_SZ|REG_MULTI_SZ|REG_DWORD|REG_QWORD|REG_BINARY", t)
	}
}

// Shortcut models one Shortcuts item ([MS-GPPREF] §2.2.1.20). Machine- or user-scope via Scope.
type Shortcut struct {
	Scope        string     `json:"scope,omitempty"`        // "user" (default) or "machine"
	Name         string     `json:"name,omitempty"`         // GPMC display name (default: base of shortcutPath)
	Action       string     `json:"action,omitempty"`       // C|R|U|D (default U)
	ShortcutPath string     `json:"shortcutPath,omitempty"` // location + name of the .lnk (required)
	TargetType   string     `json:"targetType,omitempty"`   // FILESYSTEM (default)|URL|SHELL
	TargetPath   string     `json:"targetPath,omitempty"`   // required for C|R|U
	Arguments    string     `json:"arguments,omitempty"`
	StartIn      string     `json:"startIn,omitempty"`
	IconPath     string     `json:"iconPath,omitempty"`
	IconIndex    string     `json:"iconIndex,omitempty"`
	Comment      string     `json:"comment,omitempty"`
	Window       string     `json:"window,omitempty"` // NORMAL|MAX|MIN
	ShortcutKey  string     `json:"shortcutKey,omitempty"`
	ILT          *FilterSet `json:"ilt,omitempty"`
	Common       *Common    `json:"common,omitempty"`
}

// RenderShortcutsXML renders one Shortcuts.xml for the given items, faithful to [MS-GPPREF] §2.2.1.20.
func RenderShortcutsXML(gpoGUID string, scs []Shortcut) ([]byte, error) {
	if len(scs) == 0 {
		return nil, nil
	}
	var pis []prefItem
	for _, s := range scs {
		action, err := normAction(s.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(s.ShortcutPath) == "" {
			return nil, fmt.Errorf("shortcut: shortcutPath is required")
		}
		tt := strings.ToUpper(orDefault(strings.TrimSpace(s.TargetType), "FILESYSTEM"))
		if tt != "FILESYSTEM" && tt != "URL" && tt != "SHELL" {
			return nil, fmt.Errorf("shortcut targetType %q: want FILESYSTEM|URL|SHELL", s.TargetType)
		}
		if action != "D" && strings.TrimSpace(s.TargetPath) == "" {
			return nil, fmt.Errorf("shortcut %q: targetPath is required for C|R|U", s.ShortcutPath)
		}
		name := s.Name
		if name == "" {
			name = lastSeg(strings.TrimRight(strings.ReplaceAll(s.ShortcutPath, "/", `\`), `\`))
		}
		props := []xmlAttr{
			{"action", action},
			{"shortcutPath", s.ShortcutPath},
			{"targetType", tt},
			{"targetPath", s.TargetPath},
		}
		for _, kv := range []xmlAttr{
			{"arguments", s.Arguments}, {"startIn", s.StartIn}, {"iconPath", s.IconPath},
			{"iconIndex", s.IconIndex}, {"comment", s.Comment}, {"window", strings.ToUpper(s.Window)},
			{"shortcutKey", s.ShortcutKey},
		} {
			if kv.Value != "" {
				props = append(props, kv)
			}
		}
		pis = append(pis, prefItem{name: name, action: action, uid: stableUID(gpoGUID, "shortcut", s.ShortcutPath), props: props, ilt: s.ILT, common: s.Common})
	}
	return renderPrefItems("Shortcuts", shortcutsOuterCLSID, "Shortcut", shortcutsInnerCLSID, pis)
}

// Service models one NT Services item ([MS-GPPREF] §2.2.1.19). Machine-scope only.
type Service struct {
	Name          string `json:"name,omitempty"`          // GPMC display name (default: serviceName)
	ServiceName   string `json:"serviceName,omitempty"`   // required
	ServiceAction string `json:"serviceAction,omitempty"` // NOCHANGE(default)|START|STOP|RESTART|RESTART_IF_REQUIRED
	StartupType   string `json:"startupType,omitempty"`   // NOCHANGE(default)|AUTOMATIC|BOOT|DISABLED|MANUAL|SYSTEM
	Timeout       string `json:"timeout,omitempty"`       // seconds to wait if the service is locked (default 30)
	// AccountName sets the logon account. cPassword is deliberately NOT exposed: GPP's AES key for cPassword is
	// published (MS14-025), so any password written there is effectively public.
	AccountName string `json:"accountName,omitempty"`
	Interact    *bool  `json:"interact,omitempty"` // allow the service to interact with the desktop
	// Recovery (failure actions) — the GPME "Recovery" tab:
	FirstFailure         string     `json:"firstFailure,omitempty"`         // START|STOP|RESTART|NOACTION|RESTART_IF_REQUIRED
	SecondFailure        string     `json:"secondFailure,omitempty"`        // same set
	ThirdFailure         string     `json:"thirdFailure,omitempty"`         // same set
	ResetFailCountDelay  *string    `json:"resetFailCountDelay,omitempty"`  // days before the failure count resets
	RestartServiceDelay  *string    `json:"restartServiceDelay,omitempty"`  // seconds before a RESTART action
	RestartComputerDelay *string    `json:"restartComputerDelay,omitempty"` // seconds before a computer restart
	RestartMessage       string     `json:"restartMessage,omitempty"`       // broadcast message before a restart
	FailureProgram       string     `json:"failureProgram,omitempty"`       // program to run on failure
	FailureProgramArgs   string     `json:"failureProgramArgs,omitempty"`   // arguments for FailureProgram
	ILT                  *FilterSet `json:"ilt,omitempty"`
	Common               *Common    `json:"common,omitempty"`
}

// RenderServicesXML renders one Services.xml (NTServices) for the given services, faithful to
// [MS-GPPREF] §2.2.1.19. Machine-scope only.
func RenderServicesXML(gpoGUID string, svcs []Service) ([]byte, error) {
	if len(svcs) == 0 {
		return nil, nil
	}
	var pis []prefItem
	for _, s := range svcs {
		if strings.TrimSpace(s.ServiceName) == "" {
			return nil, fmt.Errorf("service: serviceName is required")
		}
		sa := strings.ToUpper(orDefault(strings.TrimSpace(s.ServiceAction), "NOCHANGE"))
		switch sa {
		case "NOCHANGE", "START", "STOP", "RESTART", "RESTART_IF_REQUIRED":
		default:
			return nil, fmt.Errorf("service serviceAction %q: want NOCHANGE|START|STOP|RESTART|RESTART_IF_REQUIRED", s.ServiceAction)
		}
		st := strings.ToUpper(orDefault(strings.TrimSpace(s.StartupType), "NOCHANGE"))
		switch st {
		case "NOCHANGE", "AUTOMATIC", "BOOT", "DISABLED", "MANUAL", "SYSTEM":
		default:
			return nil, fmt.Errorf("service startupType %q: want NOCHANGE|AUTOMATIC|BOOT|DISABLED|MANUAL|SYSTEM", s.StartupType)
		}
		props := []xmlAttr{
			{"startupType", st},
			{"serviceName", s.ServiceName},
			{"serviceAction", sa},
			{"timeout", orDefault(strings.TrimSpace(s.Timeout), "30")},
		}
		if s.AccountName != "" || s.Interact != nil {
			if s.AccountName != "" {
				props = append(props, xmlAttr{"accountName", s.AccountName})
			}
			props = append(props, xmlAttr{"interact", b1(s.Interact, false)})
		}
		for _, e := range []struct {
			attr string
			v    string
		}{{"firstFailure", s.FirstFailure}, {"secondFailure", s.SecondFailure}, {"thirdFailure", s.ThirdFailure}} {
			if e.v == "" {
				continue
			}
			fa := strings.ToUpper(strings.TrimSpace(e.v))
			switch fa {
			case "START", "STOP", "RESTART", "NOACTION", "RESTART_IF_REQUIRED":
			default:
				return nil, fmt.Errorf("service %q: %s %q invalid (START|STOP|RESTART|NOACTION|RESTART_IF_REQUIRED)", s.ServiceName, e.attr, e.v)
			}
			props = append(props, xmlAttr{e.attr, fa})
		}
		addS := func(attr string, v *string) {
			if v != nil {
				props = append(props, xmlAttr{attr, *v})
			}
		}
		addS("resetFailCountDelay", s.ResetFailCountDelay)
		addS("restartServiceDelay", s.RestartServiceDelay)
		addS("restartComputerDelay", s.RestartComputerDelay)
		props = appendIf(props, "restartMessage", s.RestartMessage, "program", s.FailureProgram, "args", s.FailureProgramArgs)
		pis = append(pis, prefItem{name: orDefault(s.Name, s.ServiceName), action: "", uid: stableUID(gpoGUID, "svc", s.ServiceName), props: props, ilt: s.ILT, common: s.Common})
	}
	return renderPrefItems("NTServices", servicesOuterCLSID, "NTService", servicesInnerCLSID, pis)
}

// EnvVar models one Environment Variables item ([MS-GPPREF] §2.2.1.6). Scope selects system (machine) vs
// user variables, reflected in Properties@user.
type EnvVar struct {
	Scope   string `json:"scope,omitempty"`  // "machine" (default, system var) or "user"
	Action  string `json:"action,omitempty"` // C|R|U|D (default U)
	Name    string `json:"name,omitempty"`   // variable name (required)
	Value   string `json:"value,omitempty"`
	Partial *bool  `json:"partial,omitempty"` // treat value as one entry of a semicolon list (e.g. PATH)
	// AsUserVariable forces the variable kind (user: true / system: false) independently of Scope, matching
	// GPME's "User variable / System variable" choice. Nil => derive from Scope (user scope → user variable).
	AsUserVariable *bool      `json:"asUserVariable,omitempty"`
	ILT            *FilterSet `json:"ilt,omitempty"`
	Common         *Common    `json:"common,omitempty"`
}

// RenderEnvironmentXML renders one EnvironmentVariables.xml for the given variables ([MS-GPPREF] §2.2.1.6).
func RenderEnvironmentXML(gpoGUID string, vars []EnvVar) ([]byte, error) {
	if len(vars) == 0 {
		return nil, nil
	}
	var pis []prefItem
	for _, v := range vars {
		action, err := normAction(v.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(v.Name) == "" {
			return nil, fmt.Errorf("environment variable: name is required")
		}
		userVar := "0"
		if normScope(v.Scope, "machine") == "user" {
			userVar = "1"
		}
		if v.AsUserVariable != nil {
			userVar = b1(v.AsUserVariable, false)
		}
		props := []xmlAttr{
			{"action", action},
			{"name", v.Name},
			{"value", v.Value},
			{"user", userVar},
		}
		if v.Partial != nil {
			props = append(props, xmlAttr{"partial", b1(v.Partial, false)})
		}
		pis = append(pis, prefItem{name: v.Name, action: action, uid: stableUID(gpoGUID, "env", v.Scope, v.Name), props: props, ilt: v.ILT, common: v.Common})
	}
	return renderPrefItems("EnvironmentVariables", envOuterCLSID, "EnvironmentVariable", envInnerCLSID, pis)
}

// FileItem models one Files item ([MS-GPPREF] §2.2.1.7): copy/update/delete a file and set its attributes.
type FileItem struct {
	Scope      string     `json:"scope,omitempty"`  // "machine" (default) or "user"
	Name       string     `json:"name,omitempty"`   // display (default: base of targetPath)
	Action     string     `json:"action,omitempty"` // C|R|U|D (default U)
	FromPath   string     `json:"fromPath,omitempty"`
	TargetPath string     `json:"targetPath,omitempty"` // required
	ReadOnly   *bool      `json:"readOnly,omitempty"`
	Archive    *bool      `json:"archive,omitempty"`
	Hidden     *bool      `json:"hidden,omitempty"`
	Suppress   *bool      `json:"suppress,omitempty"` // suppress errors if the source is missing
	ILT        *FilterSet `json:"ilt,omitempty"`
	Common     *Common    `json:"common,omitempty"`
}

// RenderFilesXML renders one Files.xml for the given file items ([MS-GPPREF] §2.2.1.7).
func RenderFilesXML(gpoGUID string, files []FileItem) ([]byte, error) {
	if len(files) == 0 {
		return nil, nil
	}
	var pis []prefItem
	for _, f := range files {
		action, err := normAction(f.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(f.TargetPath) == "" {
			return nil, fmt.Errorf("file item: targetPath is required")
		}
		name := orDefault(f.Name, lastSeg(strings.TrimRight(strings.ReplaceAll(f.TargetPath, "/", `\`), `\`)))
		props := []xmlAttr{
			{"action", action},
			{"fromPath", f.FromPath},
			{"targetPath", f.TargetPath},
			{"readOnly", b1(f.ReadOnly, false)},
			{"archive", b1(f.Archive, true)},
			{"hidden", b1(f.Hidden, false)},
			{"suppress", b1(f.Suppress, false)},
		}
		pis = append(pis, prefItem{name: name, action: action, uid: stableUID(gpoGUID, "file", f.TargetPath), props: props, ilt: f.ILT, common: f.Common})
	}
	return renderPrefItems("Files", filesOuterCLSID, "File", filesInnerCLSID, pis)
}

// FolderItem models one Folders item ([MS-GPPREF] §2.2.1.8): create/update/delete a folder and its attributes.
type FolderItem struct {
	Scope    string `json:"scope,omitempty"`  // "machine" (default) or "user"
	Name     string `json:"name,omitempty"`   // display (default: base of path)
	Action   string `json:"action,omitempty"` // C|R|U|D (default U)
	Path     string `json:"path,omitempty"`   // required
	ReadOnly *bool  `json:"readOnly,omitempty"`
	Archive  *bool  `json:"archive,omitempty"`
	Hidden   *bool  `json:"hidden,omitempty"`
	// Deletion behaviour, applied when Action is Delete ([MS-GPPREF] Folder):
	DeleteThisFolder    *bool      `json:"deleteThisFolder,omitempty"`    // deleteFolder: delete the folder itself (if emptied)
	DeleteAllSubfolders *bool      `json:"deleteAllSubfolders,omitempty"` // deleteSubFolders: recursively delete subfolders (if emptied)
	DeleteAllFiles      *bool      `json:"deleteAllFiles,omitempty"`      // deleteFiles: delete files within the folder(s)
	AllowDeleteReadOnly *bool      `json:"allowDeleteReadOnly,omitempty"` // deleteReadOnly: allow deleting read-only files/folders
	IgnoreDeleteErrors  *bool      `json:"ignoreDeleteErrors,omitempty"`  // deleteIgnoreErrors: ignore files/folders that cannot be deleted
	ILT                 *FilterSet `json:"ilt,omitempty"`
	Common              *Common    `json:"common,omitempty"`
}

// RenderFoldersXML renders one Folders.xml for the given folder items ([MS-GPPREF] §2.2.1.8).
func RenderFoldersXML(gpoGUID string, folders []FolderItem) ([]byte, error) {
	if len(folders) == 0 {
		return nil, nil
	}
	var pis []prefItem
	for _, f := range folders {
		action, err := normAction(f.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(f.Path) == "" {
			return nil, fmt.Errorf("folder item: path is required")
		}
		name := orDefault(f.Name, lastSeg(strings.TrimRight(strings.ReplaceAll(f.Path, "/", `\`), `\`)))
		props := []xmlAttr{
			{"action", action},
			{"path", f.Path},
			{"readOnly", b1(f.ReadOnly, false)},
			{"archive", b1(f.Archive, true)},
			{"hidden", b1(f.Hidden, false)},
		}
		for _, e := range []struct {
			attr string
			v    *bool
		}{
			{"deleteFolder", f.DeleteThisFolder}, {"deleteSubFolders", f.DeleteAllSubfolders},
			{"deleteFiles", f.DeleteAllFiles}, {"deleteReadOnly", f.AllowDeleteReadOnly},
			{"deleteIgnoreErrors", f.IgnoreDeleteErrors},
		} {
			if e.v != nil {
				props = append(props, xmlAttr{e.attr, b1(e.v, false)})
			}
		}
		pis = append(pis, prefItem{name: name, action: action, uid: stableUID(gpoGUID, "folder", f.Path), props: props, ilt: f.ILT, common: f.Common})
	}
	return renderPrefItems("Folders", foldersOuterCLSID, "Folder", foldersInnerCLSID, pis)
}

// IniItem models one Ini Files item ([MS-GPPREF] §2.2.1.9): set/remove a property in an INI/INF file.
type IniItem struct {
	Scope    string     `json:"scope,omitempty"`  // "machine" (default) or "user"
	Name     string     `json:"name,omitempty"`   // display (default: property)
	Action   string     `json:"action,omitempty"` // C|R|U|D (default U)
	Path     string     `json:"path,omitempty"`   // the .ini/.inf file (required)
	Section  string     `json:"section,omitempty"`
	Property string     `json:"property,omitempty"` // the key name within the section
	Value    string     `json:"value,omitempty"`    // the data for the key
	ILT      *FilterSet `json:"ilt,omitempty"`
	Common   *Common    `json:"common,omitempty"`
}

// RenderIniXML renders one IniFiles.xml for the given items ([MS-GPPREF] §2.2.1.9).
func RenderIniXML(gpoGUID string, items []IniItem) ([]byte, error) {
	if len(items) == 0 {
		return nil, nil
	}
	var pis []prefItem
	for _, it := range items {
		action, err := normAction(it.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(it.Path) == "" {
			return nil, fmt.Errorf("ini item: path is required")
		}
		name := orDefault(it.Name, orDefault(it.Property, it.Section))
		props := []xmlAttr{
			{"action", action},
			{"path", it.Path},
			{"section", it.Section},
			{"property", it.Property},
			{"value", it.Value},
		}
		pis = append(pis, prefItem{name: name, action: action, uid: stableUID(gpoGUID, "ini", it.Path, it.Section, it.Property), props: props, ilt: it.ILT, common: it.Common})
	}
	return renderPrefItems("IniFiles", iniOuterCLSID, "Ini", iniInnerCLSID, pis)
}

// Printer models one Printers item ([MS-GPPREF] §2.2.1.15). Kind selects the inner element: a shared printer
// connection, a TCP/IP (port) printer, or a local printer. cPassword is deliberately NOT exposed (MS14-025).
type Printer struct {
	Scope      string `json:"scope,omitempty"`  // "user" (default) or "machine"
	Kind       string `json:"kind,omitempty"`   // "shared" (default) | "tcpip" | "local"
	Name       string `json:"name,omitempty"`   // GPMC display name
	Action     string `json:"action,omitempty"` // C|R|U|D (default U)
	Path       string `json:"path,omitempty"`   // shared: UNC share; tcpip: driver install UNC; local: driver name
	Default    *bool  `json:"default,omitempty"`
	SkipLocal  *bool  `json:"skipLocal,omitempty"`
	DeleteAll  *bool  `json:"deleteAll,omitempty"`
	DeleteMaps *bool  `json:"unmapAllLocalPorts,omitempty"` // deleteMaps (shared): allow connections from all local ports
	Comment    string `json:"comment,omitempty"`
	Location   string `json:"location,omitempty"`
	// shared:
	Port       string `json:"port,omitempty"`
	Persistent *bool  `json:"persistent,omitempty"`
	UserName   string `json:"userName,omitempty"`
	// tcpip:
	IPAddress     string     `json:"ipAddress,omitempty"`
	UseDNS        *bool      `json:"useDNS,omitempty"`
	LocalName     string     `json:"localName,omitempty"`
	Protocol      string     `json:"protocol,omitempty"` // PROTOCOL_RAWTCP_TYPE (default) | PROTOCOL_LPR_TYPE
	PortNumber    string     `json:"portNumber,omitempty"`
	LprQueue      string     `json:"lprQueue,omitempty"`      // LPR queue name (LPR protocol)
	DoubleSpool   *bool      `json:"doubleSpool,omitempty"`   // LPR byte counting (double spooling)
	SNMPEnabled   *bool      `json:"snmpEnabled,omitempty"`   // enable SNMP status monitoring
	SNMPCommunity string     `json:"snmpCommunity,omitempty"` // SNMP community name
	SNMPDevIndex  *string    `json:"snmpDevIndex,omitempty"`  // SNMP device index
	ILT           *FilterSet `json:"ilt,omitempty"`
	Common        *Common    `json:"common,omitempty"`
}

// RenderPrintersXML renders one Printers.xml with mixed SharedPrinter/PortPrinter/LocalPrinter inner
// elements ([MS-GPPREF] §2.2.1.15).
func RenderPrintersXML(gpoGUID string, printers []Printer) ([]byte, error) {
	if len(printers) == 0 {
		return nil, nil
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString("<Printers clsid=\"" + printersOuterCLSID + "\">\n")
	for _, p := range printers {
		action, err := normAction(p.Action)
		if err != nil {
			return nil, err
		}
		kind := strings.ToLower(strings.TrimSpace(orDefault(p.Kind, "shared")))
		var innerName, innerCLSID, name string
		var props []xmlAttr
		switch kind {
		case "shared":
			if strings.TrimSpace(p.Path) == "" {
				return nil, fmt.Errorf("printer (shared): path (UNC) is required")
			}
			innerName, innerCLSID = "SharedPrinter", sharedPrinterCLSID
			name = orDefault(p.Name, p.Path)
			props = []xmlAttr{{"action", action}, {"path", p.Path}}
			props = appendIf(props, "comment", p.Comment, "location", p.Location)
			props = append(props, xmlAttr{"default", b1(p.Default, false)}, xmlAttr{"skipLocal", b1(p.SkipLocal, false)},
				xmlAttr{"deleteAll", b1(p.DeleteAll, false)}, xmlAttr{"persistent", b1(p.Persistent, false)})
			if p.DeleteMaps != nil {
				props = append(props, xmlAttr{"deleteMaps", b1(p.DeleteMaps, false)})
			}
			props = appendIf(props, "port", p.Port, "username", p.UserName)
		case "tcpip":
			if strings.TrimSpace(p.IPAddress) == "" {
				return nil, fmt.Errorf("printer (tcpip): ipAddress is required")
			}
			innerName, innerCLSID = "PortPrinter", portPrinterCLSID
			name = orDefault(p.Name, orDefault(p.LocalName, p.IPAddress))
			proto := strings.ToUpper(orDefault(p.Protocol, "PROTOCOL_RAWTCP_TYPE"))
			if proto != "PROTOCOL_RAWTCP_TYPE" && proto != "PROTOCOL_LPR_TYPE" {
				return nil, fmt.Errorf("printer protocol %q: want PROTOCOL_RAWTCP_TYPE|PROTOCOL_LPR_TYPE", p.Protocol)
			}
			portNum := p.PortNumber
			if portNum == "" {
				if proto == "PROTOCOL_LPR_TYPE" {
					portNum = "515"
				} else {
					portNum = "9100"
				}
			}
			props = []xmlAttr{{"action", action}, {"ipAddress", p.IPAddress}, {"useDNS", b1(p.UseDNS, false)}}
			props = appendIf(props, "localName", p.LocalName, "path", p.Path)
			props = append(props, xmlAttr{"protocol", proto}, xmlAttr{"portNumber", portNum},
				xmlAttr{"default", b1(p.Default, false)}, xmlAttr{"skipLocal", b1(p.SkipLocal, false)}, xmlAttr{"deleteAll", b1(p.DeleteAll, false)})
			props = appendIf(props, "location", p.Location, "comment", p.Comment, "lprQueue", p.LprQueue, "snmpCommunity", p.SNMPCommunity)
			if p.DoubleSpool != nil {
				props = append(props, xmlAttr{"doubleSpool", b1(p.DoubleSpool, false)})
			}
			if p.SNMPEnabled != nil {
				props = append(props, xmlAttr{"snmpEnabled", b1(p.SNMPEnabled, false)})
			}
			if p.SNMPDevIndex != nil {
				props = append(props, xmlAttr{"snmpDevIndex", *p.SNMPDevIndex})
			}
		case "local":
			if strings.TrimSpace(p.Path) == "" {
				return nil, fmt.Errorf("printer (local): path (driver name) is required")
			}
			innerName, innerCLSID = "LocalPrinter", localPrinterCLSID
			name = orDefault(p.Name, p.Path)
			props = []xmlAttr{{"action", action}, {"name", name}, {"path", p.Path}}
			props = appendIf(props, "port", p.Port)
			props = append(props, xmlAttr{"default", b1(p.Default, false)}, xmlAttr{"deleteAll", b1(p.DeleteAll, false)})
			props = appendIf(props, "location", p.Location, "comment", p.Comment)
		default:
			return nil, fmt.Errorf("printer kind %q: want shared|tcpip|local", p.Kind)
		}
		if err := writePrefItem(&sb, innerName, innerCLSID, prefItem{name: name, action: action, uid: stableUID(gpoGUID, "printer", kind, name), props: props, ilt: p.ILT, common: p.Common}); err != nil {
			return nil, err
		}
	}
	sb.WriteString("</Printers>\n")
	return []byte(sb.String()), nil
}

// appendIf appends name/value xmlAttr pairs, skipping any whose value is empty. Args are (name, value) pairs.
func appendIf(props []xmlAttr, nv ...string) []xmlAttr {
	for i := 0; i+1 < len(nv); i += 2 {
		if nv[i+1] != "" {
			props = append(props, xmlAttr{nv[i], nv[i+1]})
		}
	}
	return props
}

// ScheduledTask models one Scheduled Tasks item ([MS-GPPREF] §2.2.1.18). Immediate=true renders an
// ImmediateTask (runs on the next GP refresh); otherwise a Task with Triggers. cPassword is NOT exposed
// (MS14-025): a runAs account without a stored password runs interactively or as the service/SYSTEM context.
type ScheduledTask struct {
	Scope     string `json:"scope,omitempty"`     // "machine" (default) or "user"
	Immediate *bool  `json:"immediate,omitempty"` // true => ImmediateTask
	Action    string `json:"action,omitempty"`    // C|R|U|D (default U)
	Name      string `json:"name,omitempty"`      // task name (required)
	AppName   string `json:"appName,omitempty"`   // command to run (required for C|R|U)
	Args      string `json:"args,omitempty"`
	StartIn   string `json:"startIn,omitempty"`
	Comment   string `json:"comment,omitempty"`
	Enabled   *bool  `json:"enabled,omitempty"`   // default true
	RunAs     string `json:"runAs,omitempty"`     // default: NT AUTHORITY\System (machine) or the logged-on user
	LogonType string `json:"logonType,omitempty"` // V2: InteractiveToken|S4U|Password (default per scope)
	RunLevel  string `json:"runLevel,omitempty"`  // V2: LeastPrivilege (default) | HighestAvailable
	// Legacy=true emits the XP/2003 Task/ImmediateTask format (inert on modern Windows); default is the
	// Task Scheduler 2.0 TaskV2/ImmediateTaskV2 format that actually runs on Vista+ / Server 2008+.
	Legacy   *bool         `json:"legacy,omitempty"`
	Triggers []TaskTrigger `json:"triggers,omitempty"` // for a scheduled Task (ignored for ImmediateTask)
	Settings *TaskSettings `json:"settings,omitempty"` // Task Scheduler 2.0 <Settings> (the GPME "Settings" tab); V2 only
	ILT      *FilterSet    `json:"ilt,omitempty"`
	Common   *Common       `json:"common,omitempty"`
}

// TaskSettings models the Task Scheduler 2.0 <Settings> block (the GPME "Settings" tab) for a V2 task. A nil
// field keeps the CNDS default. Durations are given in minutes and emitted as ISO-8601 (PT<n>M).
type TaskSettings struct {
	// Power:
	DisallowStartIfOnBatteries *bool `json:"disallowStartIfOnBatteries,omitempty"` // "Start the task only if on AC power"
	StopIfGoingOnBatteries     *bool `json:"stopIfGoingOnBatteries,omitempty"`     // "Stop if the computer switches to battery"
	WakeToRun                  *bool `json:"wakeToRun,omitempty"`                  // "Wake the computer to run this task"
	// Idle:
	RunOnlyIfIdle          *bool   `json:"runOnlyIfIdle,omitempty"`
	IdleDurationMinutes    *string `json:"idleDurationMinutes,omitempty"`    // wait for this much idle time
	IdleWaitTimeoutMinutes *string `json:"idleWaitTimeoutMinutes,omitempty"` // give up waiting for idle after
	StopOnIdleEnd          *bool   `json:"stopOnIdleEnd,omitempty"`          // "Stop if the computer ceases to be idle"
	RestartOnIdle          *bool   `json:"restartOnIdle,omitempty"`          // "Restart if the idle state resumes"
	// Lifecycle / timing:
	ExecutionTimeLimitMinutes       *string `json:"executionTimeLimitMinutes,omitempty"`       // "Stop the task if it runs for"; "0" = no limit
	StartWhenAvailable              *bool   `json:"startWhenAvailable,omitempty"`              // "Run as soon as possible after a missed start"
	RestartOnFailureCount           *string `json:"restartOnFailureCount,omitempty"`           // "If the task fails, restart up to N times"
	RestartOnFailureIntervalMinutes *string `json:"restartOnFailureIntervalMinutes,omitempty"` // "every N minutes"
	DeleteExpiredTaskAfterMinutes   *string `json:"deleteExpiredTaskAfterMinutes,omitempty"`   // delete the task after it expires
	RunOnlyIfNetworkAvailable       *bool   `json:"runOnlyIfNetworkAvailable,omitempty"`
	AllowStartOnDemand              *bool   `json:"allowStartOnDemand,omitempty"` // "Allow task to be run on demand" (default true)
	AllowHardTerminate              *bool   `json:"allowHardTerminate,omitempty"`
	Hidden                          *bool   `json:"hidden,omitempty"`
	// MultipleInstancesPolicy: IgnoreNew (default) | Parallel | Queue | StopExisting.
	MultipleInstancesPolicy string  `json:"multipleInstancesPolicy,omitempty"`
	Priority                *string `json:"priority,omitempty"` // 0-10 (default 7)
}

// TaskTrigger is one schedule trigger of a scheduled Task ([MS-GPPREF] §2.2.1.18.1 Triggers).
type TaskTrigger struct {
	Type         string `json:"type,omitempty"` // IDLE|ONCE|STARTUP|LOGON|DAILY|WEEKLY|MONTHLY (required)
	StartHour    string `json:"startHour,omitempty"`
	StartMinutes string `json:"startMinutes,omitempty"`
	BeginYear    string `json:"beginYear,omitempty"`
	BeginMonth   string `json:"beginMonth,omitempty"`
	BeginDay     string `json:"beginDay,omitempty"`
	Interval     string `json:"interval,omitempty"`
	Days         string `json:"days,omitempty"`   // bit mask (Sun=1,Mon=2,…)
	Months       string `json:"months,omitempty"` // bit mask (Jan=1,…)
	Week         string `json:"week,omitempty"`   // FIRST|SECOND|THIRD|FOURTH|LAST
}

var validTriggerTypes = map[string]bool{
	"IDLE": true, "ONCE": true, "STARTUP": true, "LOGON": true, "DAILY": true, "WEEKLY": true, "MONTHLY": true,
}

// RenderScheduledTasksXML renders one ScheduledTasks.xml with Task and/or ImmediateTask inner elements
// ([MS-GPPREF] §2.2.1.18).
func RenderScheduledTasksXML(gpoGUID string, tasks []ScheduledTask) ([]byte, error) {
	if len(tasks) == 0 {
		return nil, nil
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString("<ScheduledTasks clsid=\"" + schedTasksOuterCLSID + "\">\n")
	for _, t := range tasks {
		action, err := normAction(t.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(t.Name) == "" {
			return nil, fmt.Errorf("scheduled task: name is required")
		}
		if action != "D" && strings.TrimSpace(t.AppName) == "" {
			return nil, fmt.Errorf("scheduled task %q: appName is required for C|R|U", t.Name)
		}
		uid := stableUID(gpoGUID, "task", t.Name)
		immediate := t.Immediate != nil && *t.Immediate
		scope := normScope(t.Scope, "machine")
		for i := range t.Triggers {
			if !validTriggerTypes[strings.ToUpper(strings.TrimSpace(t.Triggers[i].Type))] {
				return nil, fmt.Errorf("task %q trigger type %q: want IDLE|ONCE|STARTUP|LOGON|DAILY|WEEKLY|MONTHLY", t.Name, t.Triggers[i].Type)
			}
		}
		filtersXML, err := renderFilters(withApplyOnce(t.ILT, t.Common, uid))
		if err != nil {
			return nil, err
		}
		// Default: Task Scheduler 2.0 (V2) format, which modern Windows actually runs. Legacy (XP/2003)
		// only on explicit request — it renders faithfully but is inert on Vista+ / Server 2008+.
		if t.Legacy == nil || !*t.Legacy {
			writeTaskV2(&sb, t, action, uid, immediate, scope, filtersXML)
			continue
		}
		props := []xmlAttr{{"action", action}, {"name", t.Name}, {"appName", t.AppName}}
		props = appendIf(props, "args", t.Args, "startIn", t.StartIn, "comment", t.Comment, "runAs", t.RunAs)
		props = append(props, xmlAttr{"enabled", b1(t.Enabled, true)})
		if immediate {
			if err := writePrefItem(&sb, "ImmediateTask", immediateTaskCLSID, prefItem{name: t.Name, action: action, uid: uid, props: props, ilt: t.ILT, common: t.Common}); err != nil {
				return nil, err
			}
			continue
		}
		inner := make([]xmlAttr, 0, 7)
		inner = append(inner,
			xmlAttr{"clsid", taskInnerCLSID}, xmlAttr{"name", t.Name}, xmlAttr{"status", t.Name}, xmlAttr{"image", imageForAction(action)},
			xmlAttr{"changed", changedStamp}, xmlAttr{"uid", uid},
		)
		inner, bypass := commonInner(inner, t.Common)
		inner = append(inner, xmlAttr{"bypassErrors", bypass})
		writeElem(&sb, "  ", "Task", inner, func() {
			writeElem(&sb, "    ", "Properties", props, func() {
				sb.WriteString("      <Triggers>\n")
				for _, tr := range t.Triggers {
					ta := []xmlAttr{{"type", strings.ToUpper(strings.TrimSpace(tr.Type))}}
					ta = appendIf(ta, "startHour", tr.StartHour, "startMinutes", tr.StartMinutes,
						"beginYear", tr.BeginYear, "beginMonth", tr.BeginMonth, "beginDay", tr.BeginDay,
						"interval", tr.Interval, "days", tr.Days, "months", tr.Months, "week", strings.ToUpper(tr.Week))
					writeElem(&sb, "        ", "Trigger", ta, nil)
				}
				sb.WriteString("      </Triggers>\n")
			})
			sb.WriteString(filtersXML)
		})
	}
	sb.WriteString("</ScheduledTasks>\n")
	return []byte(sb.String()), nil
}

// writeTaskV2 writes one ImmediateTaskV2 or TaskV2 ([MS-GPPREF] §2.2.1.18): the GPP wrapper carries
// action/name/runAs/logonType, and embeds a full Task Scheduler 2.0 <Task> (RegistrationInfo/Principals/
// Settings/Actions/Triggers) — the format modern Windows executes. ImmediateTaskV2 has no triggers (the CSE
// runs it at once and removes it). cpassword is never emitted (MS14-025): machine tasks run as SYSTEM, user
// tasks as the interactive user.
func writeTaskV2(sb *strings.Builder, t ScheduledTask, action, uid string, immediate bool, scope, filtersXML string) {
	machine := scope == "machine"
	runAs := t.RunAs
	logonType := t.LogonType
	runLevel := orDefault(t.RunLevel, "LeastPrivilege")
	if runAs == "" {
		if machine {
			runAs = "NT AUTHORITY\\System"
			runLevel = orDefault(t.RunLevel, "HighestAvailable")
		} else {
			runAs = "%LogonDomain%\\%LogonUser%"
		}
	}
	if logonType == "" {
		if machine {
			logonType = "S4U"
		} else {
			logonType = "InteractiveToken"
		}
	}
	innerName, innerCLSID := "TaskV2", taskV2CLSID
	if immediate {
		innerName, innerCLSID = "ImmediateTaskV2", immediateTaskV2CLSID
	}
	props := []xmlAttr{{"action", action}, {"name", t.Name}, {"runAs", runAs}, {"logonType", logonType}}
	// userContext defaults to the scope (user tasks run in the user's context); Common.RunInUserContext
	// overrides it. bypassErrors / desc / removePolicy come from the Common tab.
	userCtx := b1boolMachine(machine)
	bypass := "1"
	if t.Common != nil {
		if t.Common.RunInUserContext != nil {
			userCtx = b1(t.Common.RunInUserContext, false)
		}
		if t.Common.StopProcessingOnError != nil && *t.Common.StopProcessingOnError {
			bypass = "0"
		}
	}
	inner := []xmlAttr{
		{"clsid", innerCLSID}, {"name", t.Name}, {"image", imageForAction(action)},
		{"changed", changedStamp}, {"uid", uid}, {"userContext", userCtx},
	}
	if t.Common != nil && t.Common.Description != "" {
		inner = append(inner, xmlAttr{"desc", t.Common.Description})
	}
	if t.Common != nil && t.Common.RemoveWhenNoLongerApplied != nil {
		inner = append(inner, xmlAttr{"removePolicy", b1(t.Common.RemoveWhenNoLongerApplied, false)})
	}
	inner = append(inner, xmlAttr{"bypassErrors", bypass})
	writeElem(sb, "  ", innerName, inner, func() {
		writeElem(sb, "    ", "Properties", props, func() {
			sb.WriteString(`      <Task version="1.3">` + "\n")
			sb.WriteString("        <RegistrationInfo>\n")
			sb.WriteString("          <Author>CNDS</Author>\n")
			if t.Comment != "" {
				sb.WriteString("          <Description>" + escText(t.Comment) + "</Description>\n")
			}
			sb.WriteString("        </RegistrationInfo>\n")
			sb.WriteString("        <Principals>\n")
			sb.WriteString(`          <Principal id="Author">` + "\n")
			sb.WriteString("            <UserId>" + escText(runAs) + "</UserId>\n")
			if !machine {
				sb.WriteString("            <LogonType>" + escText(logonType) + "</LogonType>\n")
			}
			sb.WriteString("            <RunLevel>" + escText(runLevel) + "</RunLevel>\n")
			sb.WriteString("          </Principal>\n")
			sb.WriteString("        </Principals>\n")
			ts := t.Settings
			if ts == nil {
				ts = &TaskSettings{}
			}
			ptMin := func(m string) string { return "PT" + strings.TrimSpace(m) + "M" }
			sb.WriteString("        <Settings>\n")
			sb.WriteString("          <MultipleInstancesPolicy>" + escText(orDefault(ts.MultipleInstancesPolicy, "IgnoreNew")) + "</MultipleInstancesPolicy>\n")
			sb.WriteString("          <DisallowStartIfOnBatteries>" + boolStr(ts.DisallowStartIfOnBatteries, false) + "</DisallowStartIfOnBatteries>\n")
			sb.WriteString("          <StopIfGoingOnBatteries>" + boolStr(ts.StopIfGoingOnBatteries, false) + "</StopIfGoingOnBatteries>\n")
			sb.WriteString("          <AllowHardTerminate>" + boolStr(ts.AllowHardTerminate, true) + "</AllowHardTerminate>\n")
			sb.WriteString("          <StartWhenAvailable>" + boolStr(ts.StartWhenAvailable, true) + "</StartWhenAvailable>\n")
			if ts.RunOnlyIfNetworkAvailable != nil {
				sb.WriteString("          <RunOnlyIfNetworkAvailable>" + boolStr(ts.RunOnlyIfNetworkAvailable, false) + "</RunOnlyIfNetworkAvailable>\n")
			}
			sb.WriteString("          <AllowStartOnDemand>" + boolStr(ts.AllowStartOnDemand, true) + "</AllowStartOnDemand>\n")
			sb.WriteString("          <Enabled>" + boolStr(t.Enabled, true) + "</Enabled>\n")
			sb.WriteString("          <Hidden>" + boolStr(ts.Hidden, false) + "</Hidden>\n")
			sb.WriteString("          <RunOnlyIfIdle>" + boolStr(ts.RunOnlyIfIdle, false) + "</RunOnlyIfIdle>\n")
			sb.WriteString("          <IdleSettings>\n")
			if ts.IdleDurationMinutes != nil {
				sb.WriteString("            <Duration>" + ptMin(*ts.IdleDurationMinutes) + "</Duration>\n")
			}
			if ts.IdleWaitTimeoutMinutes != nil {
				sb.WriteString("            <WaitTimeout>" + ptMin(*ts.IdleWaitTimeoutMinutes) + "</WaitTimeout>\n")
			}
			sb.WriteString("            <StopOnIdleEnd>" + boolStr(ts.StopOnIdleEnd, true) + "</StopOnIdleEnd>\n")
			sb.WriteString("            <RestartOnIdle>" + boolStr(ts.RestartOnIdle, false) + "</RestartOnIdle>\n")
			sb.WriteString("          </IdleSettings>\n")
			if ts.RestartOnFailureCount != nil && ts.RestartOnFailureIntervalMinutes != nil {
				sb.WriteString("          <RestartOnFailure>\n")
				sb.WriteString("            <Interval>" + ptMin(*ts.RestartOnFailureIntervalMinutes) + "</Interval>\n")
				sb.WriteString("            <Count>" + escText(*ts.RestartOnFailureCount) + "</Count>\n")
				sb.WriteString("          </RestartOnFailure>\n")
			}
			if ts.DeleteExpiredTaskAfterMinutes != nil {
				sb.WriteString("          <DeleteExpiredTaskAfter>" + ptMin(*ts.DeleteExpiredTaskAfterMinutes) + "</DeleteExpiredTaskAfter>\n")
			}
			etl := "PT72H" // GPME default: stop the task after 3 days
			if ts.ExecutionTimeLimitMinutes != nil {
				if strings.TrimSpace(*ts.ExecutionTimeLimitMinutes) == "0" {
					etl = "PT0S" // no limit
				} else {
					etl = ptMin(*ts.ExecutionTimeLimitMinutes)
				}
			}
			sb.WriteString("          <ExecutionTimeLimit>" + etl + "</ExecutionTimeLimit>\n")
			sb.WriteString("          <WakeToRun>" + boolStr(ts.WakeToRun, false) + "</WakeToRun>\n")
			prio := "7"
			if ts.Priority != nil {
				prio = strings.TrimSpace(*ts.Priority)
			}
			sb.WriteString("          <Priority>" + escText(prio) + "</Priority>\n")
			sb.WriteString("        </Settings>\n")
			sb.WriteString("        <Triggers>\n")
			if immediate {
				// Fire as soon as the CSE registers the task — this is what makes an "immediate" task run on
				// the GP refresh (a V2 task with no trigger just sits Ready and never executes).
				sb.WriteString("          <RegistrationTrigger><Enabled>true</Enabled></RegistrationTrigger>\n")
			} else {
				for _, tr := range t.Triggers {
					sb.WriteString(taskV2Trigger(tr))
				}
			}
			sb.WriteString("        </Triggers>\n")
			sb.WriteString(`        <Actions Context="Author">` + "\n")
			sb.WriteString("          <Exec>\n")
			sb.WriteString("            <Command>" + escText(t.AppName) + "</Command>\n")
			if t.Args != "" {
				sb.WriteString("            <Arguments>" + escText(t.Args) + "</Arguments>\n")
			}
			if t.StartIn != "" {
				sb.WriteString("            <WorkingDirectory>" + escText(t.StartIn) + "</WorkingDirectory>\n")
			}
			sb.WriteString("          </Exec>\n")
			sb.WriteString("        </Actions>\n")
			sb.WriteString("      </Task>\n")
		})
		sb.WriteString(filtersXML)
	})
}

// taskV2Trigger maps a CNDS TaskTrigger to a Task Scheduler 2.0 trigger element.
func taskV2Trigger(tr TaskTrigger) string {
	start := taskV2StartBoundary(tr)
	switch strings.ToUpper(strings.TrimSpace(tr.Type)) {
	case "STARTUP":
		return "          <BootTrigger/>\n"
	case "LOGON":
		return "          <LogonTrigger/>\n"
	case "IDLE":
		return "          <IdleTrigger/>\n"
	case "ONCE":
		return "          <TimeTrigger><StartBoundary>" + start + "</StartBoundary></TimeTrigger>\n"
	case "DAILY":
		return "          <CalendarTrigger><StartBoundary>" + start + "</StartBoundary><ScheduleByDay><DaysInterval>" + orDefault(tr.Interval, "1") + "</DaysInterval></ScheduleByDay></CalendarTrigger>\n"
	case "WEEKLY":
		return "          <CalendarTrigger><StartBoundary>" + start + "</StartBoundary><ScheduleByWeek><WeeksInterval>" + orDefault(tr.Interval, "1") + "</WeeksInterval></ScheduleByWeek></CalendarTrigger>\n"
	case "MONTHLY":
		return "          <CalendarTrigger><StartBoundary>" + start + "</StartBoundary><ScheduleByMonth><MonthsInterval>" + orDefault(tr.Interval, "1") + "</MonthsInterval></ScheduleByMonth></CalendarTrigger>\n"
	}
	return ""
}

// taskV2StartBoundary builds an ISO-8601 start time from the trigger's begin date/time, with sane defaults.
func taskV2StartBoundary(tr TaskTrigger) string {
	y := orDefault(tr.BeginYear, "2020")
	mo := pad2(orDefault(tr.BeginMonth, "1"))
	d := pad2(orDefault(tr.BeginDay, "1"))
	h := pad2(orDefault(tr.StartHour, "0"))
	mi := pad2(orDefault(tr.StartMinutes, "0"))
	return y + "-" + mo + "-" + d + "T" + h + ":" + mi + ":00"
}

func pad2(s string) string {
	if len(s) == 1 {
		return "0" + s
	}
	return s
}

func b1boolMachine(machine bool) string {
	if machine {
		return "0"
	}
	return "1"
}

func boolStr(v *bool, def bool) string {
	if (v != nil && *v) || (v == nil && def) {
		return "true"
	}
	return "false"
}

// escText escapes XML text content.
func escText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// NetworkShare models one Network Shares item ([MS-GPPREF] §2.2.1.13): create/modify/delete an SMB share.
type NetworkShare struct {
	Scope   string `json:"scope,omitempty"`  // "machine" (default) or "user"
	Name    string `json:"name,omitempty"`   // share name (required)
	Action  string `json:"action,omitempty"` // C|R|U|D (default U)
	Path    string `json:"path,omitempty"`   // folder to share (required for C|R|U)
	Comment string `json:"comment,omitempty"`
	// UserLimitMode: "maximum" (MAX_ALLOWED, the default), "noChange" (NO_CHANGE, leave unchanged on update),
	// or "limit" (SET_LIMIT, restrict to MaxUsers).
	UserLimitMode string  `json:"userLimitMode,omitempty"`
	MaxUsers      *string `json:"maxUsers,omitempty"` // userLimit, required when userLimitMode="limit"
	ABE           string  `json:"abe,omitempty"`      // access-based enumeration (0|1|UNCHANGED)
	// Action modifiers: apply the action to a whole class of existing shares.
	UpdateAllRegularShares    *bool      `json:"updateAllRegularShares,omitempty"`    // allRegular (non-hidden shares)
	UpdateAllHiddenShares     *bool      `json:"updateAllHiddenShares,omitempty"`     // allHidden (hidden, non-admin shares)
	UpdateAllAdminDriveShares *bool      `json:"updateAllAdminDriveShares,omitempty"` // allAdminDrive (C$, D$, …)
	ILT                       *FilterSet `json:"ilt,omitempty"`
	Common                    *Common    `json:"common,omitempty"`
}

// RenderNetworkSharesXML renders one NetworkShares.xml ([MS-GPPREF] §2.2.1.13).
func RenderNetworkSharesXML(gpoGUID string, shares []NetworkShare) ([]byte, error) {
	if len(shares) == 0 {
		return nil, nil
	}
	var pis []prefItem
	for _, s := range shares {
		action, err := normAction(s.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(s.Name) == "" {
			return nil, fmt.Errorf("network share: name is required")
		}
		if action != "D" && strings.TrimSpace(s.Path) == "" {
			return nil, fmt.Errorf("network share %q: path is required for C|R|U", s.Name)
		}
		props := []xmlAttr{{"action", action}, {"name", s.Name}, {"path", s.Path}}
		props = appendIf(props, "comment", s.Comment, "abe", s.ABE)
		switch strings.ToLower(strings.TrimSpace(s.UserLimitMode)) {
		case "":
			// unspecified: leave limitUsers off (no change to the existing model's default behaviour)
		case "maximum":
			props = append(props, xmlAttr{"limitUsers", "MAX_ALLOWED"})
		case "nochange":
			props = append(props, xmlAttr{"limitUsers", "NO_CHANGE"})
		case "limit":
			if s.MaxUsers == nil || strings.TrimSpace(*s.MaxUsers) == "" {
				return nil, fmt.Errorf("network share %q: maxUsers is required when userLimitMode=limit", s.Name)
			}
			props = append(props, xmlAttr{"limitUsers", "SET_LIMIT"}, xmlAttr{"userLimit", *s.MaxUsers})
		default:
			return nil, fmt.Errorf("network share %q: userLimitMode %q invalid (maximum|noChange|limit)", s.Name, s.UserLimitMode)
		}
		for _, e := range []struct {
			attr string
			v    *bool
		}{{"allRegular", s.UpdateAllRegularShares}, {"allHidden", s.UpdateAllHiddenShares}, {"allAdminDrive", s.UpdateAllAdminDriveShares}} {
			if e.v != nil {
				props = append(props, xmlAttr{e.attr, b1(e.v, false)})
			}
		}
		pis = append(pis, prefItem{name: s.Name, action: action, uid: stableUID(gpoGUID, "share", s.Name), props: props, ilt: s.ILT, common: s.Common})
	}
	return renderPrefItems("NetworkShareSettings", netSharesOuterCLSID, "NetShare", netShareInnerCLSID, pis)
}

// Device models one Devices item ([MS-GPPREF] §2.2.1.4): enable or disable a device class/type.
type Device struct {
	Scope           string     `json:"scope,omitempty"`        // "machine" (default)
	Name            string     `json:"name,omitempty"`         // display (default: deviceType or deviceClass)
	DeviceAction    string     `json:"deviceAction,omitempty"` // ENABLE (default) | DISABLE
	DeviceClass     string     `json:"deviceClass,omitempty"`  // class friendly name (required)
	DeviceType      string     `json:"deviceType,omitempty"`   // device type friendly name
	DeviceClassGUID string     `json:"deviceClassGUID,omitempty"`
	DeviceTypeID    string     `json:"deviceTypeID,omitempty"`
	ILT             *FilterSet `json:"ilt,omitempty"`
	Common          *Common    `json:"common,omitempty"`
}

// RenderDevicesXML renders one Devices.xml ([MS-GPPREF] §2.2.1.4).
func RenderDevicesXML(gpoGUID string, devices []Device) ([]byte, error) {
	if len(devices) == 0 {
		return nil, nil
	}
	var pis []prefItem
	for _, d := range devices {
		da := strings.ToUpper(orDefault(strings.TrimSpace(d.DeviceAction), "ENABLE"))
		if da != "ENABLE" && da != "DISABLE" {
			return nil, fmt.Errorf("device deviceAction %q: want ENABLE|DISABLE", d.DeviceAction)
		}
		if strings.TrimSpace(d.DeviceClass) == "" {
			return nil, fmt.Errorf("device: deviceClass is required")
		}
		name := orDefault(d.Name, orDefault(d.DeviceType, d.DeviceClass))
		props := []xmlAttr{{"deviceAction", da}, {"deviceClass", d.DeviceClass}}
		props = appendIf(props, "deviceType", d.DeviceType, "deviceClassGUID", d.DeviceClassGUID, "deviceTypeID", d.DeviceTypeID)
		pis = append(pis, prefItem{name: name, action: "", uid: stableUID(gpoGUID, "device", d.DeviceClass, d.DeviceType), props: props, ilt: d.ILT, common: d.Common})
	}
	return renderPrefItems("Devices", devicesOuterCLSID, "Device", deviceInnerCLSID, pis)
}

// NameValue is one driver-specific ODBC attribute of a Data Source.
type NameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// DataSource models one Data Sources item ([MS-GPPREF] §2.2.1.2): an ODBC DSN. cpassword is NOT exposed
// (MS14-025).
type DataSource struct {
	Scope       string      `json:"scope,omitempty"`  // "user" (default) or "machine"
	Name        string      `json:"name,omitempty"`   // display (default: dsn)
	Action      string      `json:"action,omitempty"` // C|R|U|D (default U)
	DSN         string      `json:"dsn,omitempty"`    // data source name (required)
	Driver      string      `json:"driver,omitempty"` // ODBC driver name (required)
	Description string      `json:"description,omitempty"`
	UserName    string      `json:"username,omitempty"` // NETBIOS domain\user
	UserDSN     *bool       `json:"userDSN,omitempty"`  // 1 = per-user DSN, 0 = system DSN
	Attributes  []NameValue `json:"attributes,omitempty"`
	ILT         *FilterSet  `json:"ilt,omitempty"`
	Common      *Common     `json:"common,omitempty"`
}

// RenderDataSourcesXML renders one DataSources.xml ([MS-GPPREF] §2.2.1.2), with the optional <Attributes>
// child of driver-specific name/value pairs.
func RenderDataSourcesXML(gpoGUID string, dss []DataSource) ([]byte, error) {
	if len(dss) == 0 {
		return nil, nil
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	sb.WriteString("<DataSources clsid=\"" + dataSourcesOuterCLSID + "\">\n")
	for _, d := range dss {
		action, err := normAction(d.Action)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(d.DSN) == "" || strings.TrimSpace(d.Driver) == "" {
			return nil, fmt.Errorf("data source: dsn and driver are required")
		}
		props := []xmlAttr{{"action", action}}
		if d.UserDSN != nil {
			props = append(props, xmlAttr{"userDSN", b1(d.UserDSN, true)})
		}
		props = append(props, xmlAttr{"dsn", d.DSN}, xmlAttr{"driver", d.Driver})
		props = appendIf(props, "description", d.Description, "username", d.UserName)
		name := orDefault(d.Name, d.DSN)
		dsnUID := stableUID(gpoGUID, "dsn", d.DSN)
		filtersXML, err := renderFilters(withApplyOnce(d.ILT, d.Common, dsnUID))
		if err != nil {
			return nil, err
		}
		inner := make([]xmlAttr, 0, 7)
		inner = append(inner,
			xmlAttr{"clsid", dataSourceInnerCLSID}, xmlAttr{"name", name}, xmlAttr{"status", name}, xmlAttr{"image", imageForAction(action)},
			xmlAttr{"changed", changedStamp}, xmlAttr{"uid", dsnUID},
		)
		inner, bypass := commonInner(inner, d.Common)
		inner = append(inner, xmlAttr{"bypassErrors", bypass})
		writeElem(&sb, "  ", "DataSource", inner, func() {
			if len(d.Attributes) == 0 {
				writeElem(&sb, "    ", "Properties", props, nil)
			} else {
				writeElem(&sb, "    ", "Properties", props, func() {
					sb.WriteString("      <Attributes>\n")
					for _, a := range d.Attributes {
						writeElem(&sb, "        ", "Attribute", []xmlAttr{{"name", a.Name}, {"value", a.Value}}, nil)
					}
					sb.WriteString("      </Attributes>\n")
				})
			}
			sb.WriteString(filtersXML)
		})
	}
	sb.WriteString("</DataSources>\n")
	return []byte(sb.String()), nil
}
