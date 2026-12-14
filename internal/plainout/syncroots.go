// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package plainout

// This file is the sync-root detector's marker table, M1 item 9 of the
// design (Condition 15): data saying where each supported sync client keeps
// the folders it syncs. M3 writes the detector that reads it and wires it
// into the placement check (T5, 8.6). docs/sync-root-markers.md states the
// same facts for the repository owner to check, and a test keeps the two
// equal.

// SyncRootEntry says how to find one sync client's root folders on one
// operating system. A root is a folder whose contents the client uploads;
// the placement check refuses plaintext inside a detected root or in an
// ancestor of one. Detection is best effort and covers only the clients in
// the table (design C5).
//
// Locations, Configs and Markers are three independent ways to find a root,
// and Traps say how a synced place can escape them. Locations are defaults:
// most clients let the person choose another folder, so a client's
// configuration, where one is recorded, is the better source.
//
// Paths in Locations and Configs are written in one syntax on every system:
//
//   - Elements are separated by "/", on Windows and in registry keys too; a
//     detector converts with filepath.FromSlash.
//   - The first element is a placeholder or a root. "~" is the home folder
//     (Linux, macOS). "$XDG_CONFIG_HOME" and "$XDG_STATE_HOME" are those
//     variables, or "~/.config" and "~/.local/state" when unset or empty
//     (Linux). "%USERPROFILE%", "%APPDATA%" and "%LOCALAPPDATA%" are those
//     variables (Windows). "%OneDrive%", "%OneDriveConsumer%" and
//     "%OneDriveCommercial%" are variables the OneDrive app sets, and a path
//     that uses an unset one is skipped (Windows). An empty first element
//     makes the path absolute (Linux, macOS). A drive letter such as "G:"
//     is the root of that drive (Windows). "HKCU" and "HKLM" are the
//     current-user and local-machine registry hives, used only when Format
//     is FormatRegistry (Windows).
//   - Every later element is one file, folder or registry-key name. A "*"
//     in it stands for any run of characters, as in path.Match; no other
//     pattern character appears.
//
// Every fact carries its provenance: "[docs: <URL>]" when it was confirmed
// on that page of the vendor's public documentation (read on 2026-12-08),
// or "[recall]" when it is unverified and is for the repository owner to
// check.
type SyncRootEntry struct {
	// Client is the sync client's name, such as "Dropbox".
	Client string
	// GOOS is the operating system as runtime.GOOS names it: "linux",
	// "darwin" or "windows".
	GOOS string
	// Locations are folders that are roots by default.
	Locations []RootLocation
	// Configs are configuration files and registry keys that list roots.
	Configs []RootConfig
	// Markers are names of files or folders that sit inside a root.
	Markers []RootMarker
	// Traps are ways a synced place can escape the three methods above.
	Traps []RootTrap
}

// RootLocation is a folder that is a sync root by default.
type RootLocation struct {
	// Path is the folder, in the syntax described at SyncRootEntry.
	Path string
	// Note says when the location applies; it may be empty.
	Note string
	// Source is the provenance: "[docs: <URL>]" or "[recall]".
	Source string
}

// ConfigFormat says how a configuration is written, and so how a detector
// reads the field that holds a root path.
type ConfigFormat string

// The configuration formats the table uses.
const (
	// FormatINI is an INI file of sections and key=value lines.
	FormatINI ConfigFormat = "ini"
	// FormatJSON is a JSON document.
	FormatJSON ConfigFormat = "json"
	// FormatXML is an XML document.
	FormatXML ConfigFormat = "xml"
	// FormatRegistry is a Windows registry key; Field names a value in it.
	FormatRegistry ConfigFormat = "registry"
)

// RootConfig is a configuration file or registry key that lists roots.
type RootConfig struct {
	// Path is the file or registry key, in the syntax described at
	// SyncRootEntry.
	Path string
	// Format is how the file or key is written.
	Format ConfigFormat
	// Field names the setting that holds a root path: an INI key, JSON
	// members, an XPath to an XML attribute, or a registry value name.
	Field string
	// Note says when the configuration applies or how to read Field; it may
	// be empty.
	Note string
	// Source is the provenance of Path and Format: "[docs: <URL>]" or
	// "[recall]".
	Source string
	// FieldSource is the provenance of Field, which can differ from Source:
	// a vendor may document where a file is but not what is inside it.
	FieldSource string
}

// RootMarker is the name of a file or folder that sits inside a root.
type RootMarker struct {
	// Name is one file or folder name, never a path. A "*" stands for any
	// run of characters, as in path.Match.
	Name string
	// Note says what the file or folder is; it may be empty.
	Note string
	// Source is the provenance: "[docs: <URL>]" or "[recall]".
	Source string
}

// TrapKind names a kind of trap, so that a detector can act on it.
type TrapKind string

// The kinds of trap.
const (
	// TrapRedirectedFolders means the client can move or sync standard
	// folders, such as Desktop and Documents, so they are synced although
	// no listed root contains their usual path.
	TrapRedirectedFolders TrapKind = "redirected folders"
	// TrapUnlistedRoot means a root, or another synced folder, can be in a
	// place the Locations do not list.
	TrapUnlistedRoot TrapKind = "unlisted root"
	// TrapOnlineOnly means files in a root can be online-only placeholders
	// whose contents are not on this device.
	TrapOnlineOnly TrapKind = "online-only files"
	// TrapVirtualDrive means the root is on a virtual drive rather than in a
	// folder under the home folder.
	TrapVirtualDrive TrapKind = "virtual drive"
	// TrapLinkedPath means a symbolic link or junction at another path leads
	// into a root, so a path that does not look synced can be.
	TrapLinkedPath TrapKind = "linked path"
)

// RootTrap is a way a synced place can escape detection by location,
// configuration and marker.
type RootTrap struct {
	// Kind is the kind of trap.
	Kind TrapKind
	// Text describes the trap in a sentence.
	Text string
	// Source is the provenance: "[docs: <URL>]" or "[recall]".
	Source string
}

// SyncRootTable returns the marker table: one entry for each supported sync
// client on each operating system it runs on. Each call builds a new table,
// so a caller may change what it receives.
func SyncRootTable() []SyncRootEntry {
	var table []SyncRootEntry
	for _, entries := range [][]SyncRootEntry{
		nextcloudEntries(),
		dropboxEntries(),
		oneDriveEntries(),
		iCloudDriveEntries(),
		googleDriveEntries(),
		syncthingEntries(),
	} {
		table = append(table, entries...)
	}
	return table
}

// SyncRootsFor returns the table's entries for one operating system, named
// as runtime.GOOS names it ("linux", "darwin" or "windows"), in table order.
// It returns nil for any other value.
func SyncRootsFor(goos string) []SyncRootEntry {
	var out []SyncRootEntry
	for _, e := range SyncRootTable() {
		if e.GOOS == goos {
			out = append(out, e)
		}
	}
	return out
}

// Provenance of the facts below. Each docs source is a public page of the
// vendor's documentation, read on 2026-12-08.
const (
	srcRecall = "[recall]"

	srcNextcloudConfigFile      = "[docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/configfile.html]"
	srcNextcloudInstallation    = "[docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/installation.html]"
	srcNextcloudUsage           = "[docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/usage.html]"
	srcNextcloudFileProvider    = "[docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/macosfileprovider.html]"
	srcNextcloudTroubleshooting = "[docs: https://docs.nextcloud.com/server/stable/admin_manual/desktop/troubleshooting.html]"

	srcDropboxLocate       = "[docs: https://help.dropbox.com/installs/locate-dropbox-folder]"
	srcDropboxPaired       = "[docs: https://help.dropbox.com/account-access/paired-account-folder-path]"
	srcDropboxCache        = "[docs: https://help.dropbox.com/delete-restore/cache-folder]"
	srcDropboxHidden       = "[docs: https://help.dropbox.com/installs/hidden-folder]"
	srcDropboxReinstall    = "[docs: https://help.dropbox.com/installs/advanced-reinstall]"
	srcDropboxDomains      = "[docs: https://help.dropbox.com/installs/fix-domain-conflict-on-mac]"
	srcDropboxFileProvider = "[docs: https://help.dropbox.com/installs/macos-support-for-expected-changes]"
	srcDropboxBackup       = "[docs: https://help.dropbox.com/organize/dropbox-backup]"

	srcOneDriveKnownFolders = "[docs: https://learn.microsoft.com/en-us/sharepoint/redirect-known-folders]"
	srcOneDrivePolicies     = "[docs: https://learn.microsoft.com/en-us/sharepoint/use-group-policy]"
	srcOneDriveOnDemandWin  = "[docs: https://support.microsoft.com/en-us/onedrive/save-disk-space-with-onedrive-files-on-demand-for-windows]"
	srcOneDriveOnDemandMac  = "[docs: https://learn.microsoft.com/en-us/sharepoint/files-on-demand-mac]"
	srcOneDriveMacDeploy    = "[docs: https://learn.microsoft.com/en-us/sharepoint/deploy-and-configure-on-macos]"
	srcOneDriveMacSyncRoot  = "[docs: https://techcommunity.microsoft.com/blog/onedriveblog/inside-the-new-files-on-demand-experience-on-macos/3058922]"

	srcICloudDesktopDocuments = "[docs: https://support.apple.com/en-us/109344]"
	srcICloudMacStorage       = "[docs: https://support.apple.com/guide/mac-help/store-files-in-icloud-drive-mchle5a61431/mac]"
	srcICloudWindows          = "[docs: https://support.apple.com/guide/icloud-windows/set-up-icloud-drive-icw0144825a5/icloud]"

	srcGoogleDriveFixProblems  = "[docs: https://support.google.com/drive/answer/2565956?co=GENIE.Platform%3DDesktop]"
	srcGoogleDriveSettings     = "[docs: https://support.google.com/drive/answer/13470231]"
	srcGoogleDriveStreamMirror = "[docs: https://support.google.com/drive/answer/13401938]"
	srcGoogleDriveMacOS        = "[docs: https://support.google.com/drive/answer/12178485]"
	srcGoogleDriveAdmin        = "[docs: https://knowledge.workspace.google.com/admin/drive/advanced-drive-for-desktop-configuration]"

	srcSyncthingConfig = "[docs: https://docs.syncthing.net/users/config.html]"
	srcSyncthingStart  = "[docs: https://docs.syncthing.net/intro/getting-started.html]"
	srcSyncthingFAQ    = "[docs: https://docs.syncthing.net/users/faq.html]"
)

// nextcloudEntries covers the Nextcloud desktop client. Its documentation
// gives the configuration file's place and INI format but says the account
// and folder values inside are not documented, so the field is [recall].
func nextcloudEntries() []SyncRootEntry {
	const (
		field  = `[Accounts] <account>\<group>\<n>\localPath`
		groups = "group is `Folders`, `Multifolders` or `FoldersWithPlaceholders`"
	)
	journal := RootMarker{
		Name:   ".sync_*.db",
		Note:   "the hidden sync journal in the folder of every account; `*` is a hash",
		Source: srcNextcloudTroubleshooting,
	}
	connections := RootTrap{
		Kind:   TrapUnlistedRoot,
		Text:   "An account can have more than one folder sync connection, so there can be roots besides the default folder.",
		Source: srcNextcloudUsage,
	}
	return []SyncRootEntry{
		{
			Client:    "Nextcloud",
			GOOS:      "linux",
			Locations: []RootLocation{{Path: "~/Nextcloud", Note: "the default local folder", Source: srcNextcloudInstallation}},
			Configs: []RootConfig{
				{Path: "~/.config/Nextcloud/nextcloud.cfg", Format: FormatINI, Field: field, Note: groups,
					Source: srcNextcloudConfigFile, FieldSource: srcRecall},
			},
			Markers: []RootMarker{journal},
			Traps:   []RootTrap{connections},
		},
		{
			Client:    "Nextcloud",
			GOOS:      "darwin",
			Locations: []RootLocation{{Path: "~/Nextcloud", Note: "the default local folder", Source: srcNextcloudInstallation}},
			Configs: []RootConfig{
				{Path: "~/Library/Containers/com.nextcloud.desktopclient/Data/Library/Preferences/Nextcloud/nextcloud.cfg",
					Format: FormatINI, Field: field, Note: "version 33.0.0 and later; " + groups,
					Source: srcNextcloudConfigFile, FieldSource: srcRecall},
				{Path: "~/Library/Preferences/Nextcloud/nextcloud.cfg", Format: FormatINI, Field: field,
					Note: "versions before 33.0.0; " + groups, Source: srcNextcloudConfigFile, FieldSource: srcRecall},
			},
			Markers: []RootMarker{journal},
			Traps: []RootTrap{
				connections,
				{Kind: TrapUnlistedRoot, Text: "With the File Provider extension enabled, an account appears as a location in the Finder sidebar, and macOS decides where its files are on disk.",
					Source: srcNextcloudFileProvider},
				{Kind: TrapOnlineOnly, Text: "With the File Provider extension, a file can appear in Finder before it is downloaded.",
					Source: srcNextcloudFileProvider},
			},
		},
		{
			Client:    "Nextcloud",
			GOOS:      "windows",
			Locations: []RootLocation{{Path: "%USERPROFILE%/Nextcloud", Note: "the default local folder", Source: srcNextcloudInstallation}},
			Configs: []RootConfig{
				{Path: "%APPDATA%/Nextcloud/nextcloud.cfg", Format: FormatINI, Field: field, Note: groups,
					Source: srcNextcloudConfigFile, FieldSource: srcRecall},
			},
			Markers: []RootMarker{journal},
			Traps: []RootTrap{
				connections,
				{Kind: TrapOnlineOnly, Text: "With virtual file support enabled, files can be placeholders that are downloaded only when opened.",
					Source: srcRecall},
			},
		},
	}
}

// dropboxEntries covers the Dropbox desktop app. On macOS 12.5 and later it
// can run on Apple's File Provider, which moves the Dropbox folder into
// ~/Library/CloudStorage.
func dropboxEntries() []SyncRootEntry {
	const (
		infoField = "personal.path, business.path"
		infoNote  = "one object per linked account"
		linked    = "a name in brackets, such as `Dropbox (Personal)`, when a team account is linked"
	)
	cache := RootMarker{Name: ".dropbox.cache", Note: "a hidden cache folder in the root", Source: srcDropboxCache}
	hidden := RootMarker{
		Name:   ".dropbox",
		Note:   "hidden; also in shared folders inside the root, so it marks a place inside Dropbox",
		Source: srcDropboxHidden,
	}
	renamed := RootTrap{
		Kind:   TrapLinkedPath,
		Text:   "If the Dropbox folder is renamed, Dropbox leaves a hidden link with the old name that leads into the renamed folder.",
		Source: srcDropboxHidden,
	}
	backupAny := RootTrap{
		Kind:   TrapUnlistedRoot,
		Text:   "Dropbox Backup can back up any folder in the home folder without moving it into the Dropbox folder.",
		Source: srcDropboxBackup,
	}
	backupMoved := RootTrap{
		Kind:   TrapRedirectedFolders,
		Text:   "Older versions of Dropbox Backup moved backed-up folders, such as Desktop and Documents, into the Dropbox folder.",
		Source: srcDropboxBackup,
	}
	return []SyncRootEntry{
		{
			Client: "Dropbox",
			GOOS:   "linux",
			Locations: []RootLocation{
				{Path: "~/Dropbox", Note: "a personal account", Source: srcDropboxLocate},
				{Path: "~/* Dropbox", Note: "a team account, named after the team", Source: srcDropboxCache},
				{Path: "~/Dropbox (*)", Note: linked, Source: srcDropboxCache},
			},
			Configs: []RootConfig{
				{Path: "~/.dropbox/info.json", Format: FormatJSON, Field: infoField, Note: infoNote,
					Source: srcDropboxLocate, FieldSource: srcDropboxLocate},
			},
			Markers: []RootMarker{cache, {Name: hidden.Name, Note: hidden.Note, Source: srcRecall}},
		},
		{
			Client: "Dropbox",
			GOOS:   "darwin",
			Locations: []RootLocation{
				{Path: "~/Library/CloudStorage/Dropbox", Note: "Dropbox on File Provider", Source: srcDropboxReinstall},
				{Path: "~/Library/CloudStorage/Dropbox *",
					Note:   "one folder per account on File Provider when several are linked; the help page's examples are `Dropbox - Personal` and `Dropbox – Work Team`",
					Source: srcDropboxDomains},
				{Path: "~/Dropbox", Note: "a personal account, without File Provider", Source: srcDropboxPaired},
				{Path: "~/* Dropbox", Note: "a team account, named after the team, without File Provider", Source: srcDropboxCache},
				{Path: "~/Dropbox (*)", Note: linked + ", without File Provider", Source: srcDropboxPaired},
			},
			Configs: []RootConfig{
				{Path: "~/.dropbox/info.json", Format: FormatJSON, Field: infoField, Note: infoNote,
					Source: srcDropboxLocate, FieldSource: srcDropboxLocate},
			},
			Markers: []RootMarker{
				{Name: cache.Name, Note: cache.Note + ", without File Provider only", Source: srcDropboxCache},
				hidden,
			},
			Traps: []RootTrap{
				{Kind: TrapOnlineOnly, Text: "On File Provider, files not marked available offline can be made online-only automatically when the disk is low on space.",
					Source: srcDropboxFileProvider},
				renamed,
				backupAny,
				backupMoved,
			},
		},
		{
			Client: "Dropbox",
			GOOS:   "windows",
			Locations: []RootLocation{
				{Path: "%USERPROFILE%/Dropbox", Note: "a personal account", Source: srcDropboxPaired},
				{Path: "%USERPROFILE%/* Dropbox", Note: "a team account, named after the team", Source: srcDropboxCache},
				{Path: "%USERPROFILE%/Dropbox (*)", Note: linked, Source: srcDropboxPaired},
			},
			Configs: []RootConfig{
				{Path: "%APPDATA%/Dropbox/info.json", Format: FormatJSON, Field: infoField, Note: infoNote,
					Source: srcDropboxLocate, FieldSource: srcDropboxLocate},
				{Path: "%LOCALAPPDATA%/Dropbox/info.json", Format: FormatJSON, Field: infoField, Note: infoNote,
					Source: srcDropboxLocate, FieldSource: srcDropboxLocate},
			},
			Markers: []RootMarker{cache, hidden},
			Traps: []RootTrap{
				renamed,
				backupAny,
				backupMoved,
				{Kind: TrapOnlineOnly, Text: "Files can be made online-only, leaving a placeholder on disk.", Source: srcRecall},
			},
		},
	}
}

// oneDriveEntries covers Microsoft's OneDrive app, which has no Linux
// version. On macOS 12.1 and later it runs on Apple's File Provider, which
// moved its folder into ~/Library/CloudStorage.
func oneDriveEntries() []SyncRootEntry {
	return []SyncRootEntry{
		{
			Client: "OneDrive",
			GOOS:   "darwin",
			Locations: []RootLocation{
				{Path: "~/Library/CloudStorage/OneDrive-Personal", Note: "a personal account, macOS 12.1 and later", Source: srcOneDriveMacSyncRoot},
				{Path: "~/Library/CloudStorage/OneDrive-*", Note: "work or school accounts and synced libraries, named after the organisation",
					Source: srcRecall},
				{Path: "~/OneDrive", Note: "the usual folder before the move to `~/Library/CloudStorage`", Source: srcRecall},
				{Path: "~/OneDrive - *", Note: "a work or school account before the move, named after the organisation", Source: srcRecall},
			},
			Traps: []RootTrap{
				{Kind: TrapLinkedPath, Text: "After the move to `~/Library/CloudStorage`, the folder chosen at setup, such as `~/OneDrive`, becomes a link to the new root.",
					Source: srcOneDriveMacSyncRoot},
				{Kind: TrapOnlineOnly, Text: "With Files On-Demand, files can be online-only.", Source: srcOneDriveOnDemandMac},
				{Kind: TrapRedirectedFolders, Text: "Folder Backup can move the Desktop and Documents folders into OneDrive.", Source: srcOneDriveMacDeploy},
			},
		},
		{
			Client: "OneDrive",
			GOOS:   "windows",
			Locations: []RootLocation{
				{Path: "%OneDrive%", Note: "set by the OneDrive app to an account's folder", Source: srcRecall},
				{Path: "%OneDriveConsumer%", Note: "set by the OneDrive app to the personal account's folder", Source: srcRecall},
				{Path: "%OneDriveCommercial%", Note: "set by the OneDrive app to the work or school account's folder", Source: srcRecall},
				{Path: "%USERPROFILE%/OneDrive", Note: "a personal account", Source: srcRecall},
				{Path: "%USERPROFILE%/OneDrive - *", Note: "a work or school account, named after the organisation", Source: srcOneDrivePolicies},
			},
			Configs: []RootConfig{
				{Path: "HKCU/Software/Microsoft/OneDrive/Accounts/Personal", Format: FormatRegistry, Field: "UserFolder",
					Note: "the personal account", Source: srcRecall, FieldSource: srcRecall},
				{Path: "HKCU/Software/Microsoft/OneDrive/Accounts/Business*", Format: FormatRegistry, Field: "UserFolder",
					Note: "one key per work or school account: `Business1`, `Business2` and so on", Source: srcRecall, FieldSource: srcRecall},
				{Path: "HKCU/Software/SyncEngines/Providers/OneDrive/*", Format: FormatRegistry, Field: "MountPoint",
					Note: "one key per synced library, SharePoint libraries outside the OneDrive folder included", Source: srcRecall, FieldSource: srcRecall},
			},
			Traps: []RootTrap{
				{Kind: TrapRedirectedFolders, Text: "Known Folder Move can redirect Desktop, Documents, Pictures, Screenshots and Camera Roll into OneDrive.",
					Source: srcOneDriveKnownFolders},
				{Kind: TrapOnlineOnly, Text: "Files On-Demand is on by default from OneDrive build 23.066, so files can be online-only.",
					Source: srcOneDriveOnDemandWin},
				{Kind: TrapUnlistedRoot, Text: "An administrator can change the name and the parent folder of a work or school account's folder by policy (`CustomSyncRootFolderName`, `DefaultRootDir`).",
					Source: srcOneDrivePolicies},
				{Kind: TrapUnlistedRoot, Text: "Synced SharePoint libraries can sit outside the OneDrive folder, in a folder named after the organisation.",
					Source: srcRecall},
			},
		},
	}
}

// iCloudDriveEntries covers iCloud Drive, built into macOS and in the
// iCloud for Windows app; Apple makes no Linux version. Apple's user
// documentation does not give the macOS folder paths, so they are [recall].
func iCloudDriveEntries() []SyncRootEntry {
	return []SyncRootEntry{
		{
			Client: "iCloud Drive",
			GOOS:   "darwin",
			Locations: []RootLocation{
				{Path: "~/Library/Mobile Documents/com~apple~CloudDocs", Note: "the iCloud Drive folder", Source: srcRecall},
				{Path: "~/Library/Mobile Documents", Note: "holds the iCloud Drive folder and each app's iCloud folder, all of them synced", Source: srcRecall},
			},
			Traps: []RootTrap{
				{Kind: TrapRedirectedFolders, Text: "Desktop & Documents Folders stores the Desktop and Documents folders in iCloud Drive.",
					Source: srcICloudDesktopDocuments},
				{Kind: TrapOnlineOnly, Text: "Optimize Mac Storage lets the Mac keep documents only in iCloud when space is needed.",
					Source: srcICloudMacStorage},
				{Kind: TrapOnlineOnly, Text: "Before macOS 14, a file kept only in iCloud appears on disk as a hidden stub whose name ends in `.icloud`.",
					Source: srcRecall},
			},
		},
		{
			Client: "iCloud Drive",
			GOOS:   "windows",
			Locations: []RootLocation{
				{Path: "%USERPROFILE%/iCloud Drive", Note: "the default folder", Source: srcICloudWindows},
				{Path: "%USERPROFILE%/iCloudDrive", Note: "the folder's name in older versions of iCloud for Windows", Source: srcRecall},
			},
			Traps: []RootTrap{
				{Kind: TrapUnlistedRoot, Text: "From iCloud for Windows 14, the person can keep iCloud Drive in another folder.", Source: srcICloudWindows},
				{Kind: TrapOnlineOnly, Text: "Only files under 1 MB are downloaded automatically, so a larger file can be a placeholder.", Source: srcICloudWindows},
			},
		},
	}
}

// googleDriveEntries covers Google Drive for desktop, which has no Linux
// version. On macOS 12.1 and later it runs on Apple's File Provider.
func googleDriveEntries() []SyncRootEntry {
	const mountField = "DefaultMountPoint"
	shortcuts := RootMarker{Name: ".shortcut-targets-by-id", Note: "a hidden folder at the top of the streamed drive", Source: srcRecall}
	download := RootMarker{Name: ".tmp.drivedownload", Note: "a hidden folder in a mirrored My Drive folder", Source: srcRecall}
	upload := RootMarker{Name: ".tmp.driveupload", Note: "a hidden folder in a mirrored My Drive folder", Source: srcRecall}
	mirror := RootTrap{Kind: TrapUnlistedRoot, Text: "In mirror mode, My Drive is kept in a folder the person chooses.", Source: srcGoogleDriveStreamMirror}
	inPlace := RootTrap{
		Kind:   TrapRedirectedFolders,
		Text:   "The Desktop and other folders on the computer can be mirrored to Drive where they are.",
		Source: srcGoogleDriveStreamMirror,
	}
	streamed := RootTrap{Kind: TrapOnlineOnly, Text: "Streamed files are available only online unless made available offline.", Source: srcGoogleDriveStreamMirror}
	return []SyncRootEntry{
		{
			Client: "Google Drive",
			GOOS:   "darwin",
			Locations: []RootLocation{
				{Path: "~/Library/CloudStorage/GoogleDrive-*",
					Note:   "File Provider, macOS 12.1 and later, one folder per account; Google documents the `~/Library/CloudStorage` part only",
					Source: srcRecall},
				{Path: "/Volumes/GoogleDrive", Note: "the default streaming location before File Provider", Source: srcGoogleDriveMacOS},
			},
			Markers: []RootMarker{shortcuts, download, upload},
			Traps:   []RootTrap{mirror, inPlace, streamed},
		},
		{
			Client: "Google Drive",
			GOOS:   "windows",
			Locations: []RootLocation{
				{Path: "G:", Note: "the virtual drive used for streaming, G being the default letter", Source: srcGoogleDriveFixProblems},
				{Path: "%USERPROFILE%/My Drive", Note: "My Drive in mirror mode", Source: srcRecall},
			},
			Configs: []RootConfig{
				{Path: "HKCU/Software/Google/DriveFS", Format: FormatRegistry, Field: mountField,
					Note: "the user's setting, a drive letter or a folder path", Source: srcGoogleDriveAdmin, FieldSource: srcGoogleDriveAdmin},
				{Path: "HKLM/Software/Google/DriveFS", Format: FormatRegistry, Field: mountField,
					Note: "the host-wide setting", Source: srcGoogleDriveAdmin, FieldSource: srcGoogleDriveAdmin},
				{Path: "HKLM/Software/Policies/Google/DriveFS", Format: FormatRegistry, Field: mountField,
					Note: "the administrator's override", Source: srcGoogleDriveAdmin, FieldSource: srcGoogleDriveAdmin},
			},
			Markers: []RootMarker{shortcuts, download, upload},
			Traps: []RootTrap{
				{Kind: TrapVirtualDrive, Text: "Streaming puts Drive on a virtual drive, G: by default or the next free letter, rather than in a folder under the home folder.",
					Source: srcGoogleDriveFixProblems},
				{Kind: TrapUnlistedRoot, Text: "The person can stream to a folder instead of a drive letter, or choose another letter.",
					Source: srcGoogleDriveSettings},
				mirror,
				inPlace,
				streamed,
			},
		},
	}
}

// syncthingEntries covers Syncthing, whose roots are whatever folders the
// person adds; its config.xml lists them all.
func syncthingEntries() []SyncRootEntry {
	const (
		folderPath = "/configuration/folder/@path"
		folderNote = "one `folder` element per root; the `folder` inside `defaults` is a template, not a root"
	)
	marker := RootMarker{
		Name:   ".stfolder",
		Note:   "a folder by default; the advanced setting Marker Name can name another file or folder",
		Source: srcSyncthingFAQ,
	}
	added := RootTrap{
		Kind:   TrapUnlistedRoot,
		Text:   "The person can add folders at any path; `config.xml` has a `folder` element for each.",
		Source: srcSyncthingConfig,
	}
	moved := RootTrap{
		Kind:   TrapUnlistedRoot,
		Text:   "The configuration folder moves with the `--config` or `--home` options or the `STCONFDIR` or `STHOMEDIR` variables.",
		Source: srcSyncthingConfig,
	}
	return []SyncRootEntry{
		{
			Client:    "Syncthing",
			GOOS:      "linux",
			Locations: []RootLocation{{Path: "~/Sync", Note: "the Default Folder made at first start", Source: srcSyncthingStart}},
			Configs: []RootConfig{
				{Path: "$XDG_STATE_HOME/syncthing/config.xml", Format: FormatXML, Field: folderPath,
					Note: "version 1.27.0 and later; " + folderNote, Source: srcSyncthingConfig, FieldSource: srcSyncthingConfig},
				{Path: "$XDG_CONFIG_HOME/syncthing/config.xml", Format: FormatXML, Field: folderPath,
					Note: "installations from before version 1.27.0; " + folderNote, Source: srcSyncthingConfig, FieldSource: srcSyncthingConfig},
			},
			Markers: []RootMarker{marker},
			Traps:   []RootTrap{added, moved},
		},
		{
			Client:    "Syncthing",
			GOOS:      "darwin",
			Locations: []RootLocation{{Path: "~/Sync", Note: "the Default Folder made at first start", Source: srcSyncthingStart}},
			Configs: []RootConfig{
				{Path: "~/Library/Application Support/Syncthing/config.xml", Format: FormatXML, Field: folderPath,
					Note: folderNote, Source: srcSyncthingConfig, FieldSource: srcSyncthingConfig},
			},
			Markers: []RootMarker{marker},
			Traps:   []RootTrap{added, moved},
		},
		{
			Client:    "Syncthing",
			GOOS:      "windows",
			Locations: []RootLocation{{Path: "%USERPROFILE%/Sync", Note: "the Default Folder made at first start", Source: srcSyncthingStart}},
			Configs: []RootConfig{
				{Path: "%LOCALAPPDATA%/Syncthing/config.xml", Format: FormatXML, Field: folderPath,
					Note: folderNote, Source: srcSyncthingConfig, FieldSource: srcSyncthingConfig},
			},
			Markers: []RootMarker{marker},
			Traps:   []RootTrap{added, moved},
		},
	}
}
