# Sync-root markers

This is the sync-root detector's marker table (design section 12, M1 item 9, Condition 15), written out for the repository owner to check. A fact marked [recall] is unverified: it was written from memory and has not been checked against the vendor's documentation. A fact marked [docs: …] was found on that public vendor page on 8 December 2026. Detection built on this table is best effort (design claim C5): it recognises only the sync clients listed here, and only through the locations, configuration files and markers recorded, so a folder synced by another client, or moved where none of these reach, is not detected, and the first-run text says so.

The same facts are the data in `internal/plainout/syncroots.go`, which M3 wires into the placement check (design T5 and 8.6). A test fails when this file and that one differ, so a correction goes into both.

## How to read the entries

Each client has one section per operating system it runs on. Every line is one fact, followed by where it came from.

- **Location**: a folder that is a sync root by default. Most clients let the person choose another folder, so a configuration file, where one is recorded, is the better source.
- **Config**: a configuration file or Windows registry key that lists roots, its format, and the field that holds a root's path. The file's place and the field can have different provenance, so each has its own.
- **Marker**: the name of a file or folder that sits inside a root.
- **Trap**: a way a synced place can escape the three methods above. The kinds are: redirected folders (standard folders such as Desktop and Documents become synced), unlisted root (a root or synced folder somewhere no location lists), online-only files (placeholders whose contents are not on the device), virtual drive (a root on a drive letter, not under the home folder), and linked path (a link at another path leads into a root).

Paths use `/` between elements on every system, registry keys included. The first element is one of these:

- `~`: the home folder (Linux, macOS).
- `$XDG_CONFIG_HOME`, `$XDG_STATE_HOME`: those variables, or `~/.config` and `~/.local/state` when they are unset or empty (Linux).
- `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`: those variables (Windows).
- `%OneDrive%`, `%OneDriveConsumer%`, `%OneDriveCommercial%`: variables the OneDrive app sets; a path that uses an unset one is skipped (Windows).
- Nothing before the first `/`: an absolute path (Linux, macOS).
- A drive letter such as `G:`: the root of that drive (Windows).
- `HKCU`, `HKLM`: the current-user and local-machine registry hives, for a configuration whose format is `registry` (Windows).

In any later element, `*` stands for any run of characters within one name, as in Go's `path.Match`.

## Nextcloud

The Nextcloud desktop client, for Linux, macOS and Windows. Its documentation gives the configuration file's place and format but says the account and folder values inside it are not documented, so the field is [recall].

### Linux

- Location: `~/Nextcloud`, the default local folder. [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/installation.html]
- Config: `~/.config/Nextcloud/nextcloud.cfg` (ini), roots in `[Accounts] <account>\<group>\<n>\localPath`, group is `Folders`, `Multifolders` or `FoldersWithPlaceholders`. File [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/configfile.html]; field [recall].
- Marker: `.sync_*.db`, the hidden sync journal in the folder of every account; `*` is a hash. [docs: https://docs.nextcloud.com/server/stable/admin_manual/desktop/troubleshooting.html]
- Trap, unlisted root: An account can have more than one folder sync connection, so there can be roots besides the default folder. [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/usage.html]

### macOS

- Location: `~/Nextcloud`, the default local folder. [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/installation.html]
- Config: `~/Library/Containers/com.nextcloud.desktopclient/Data/Library/Preferences/Nextcloud/nextcloud.cfg` (ini), roots in `[Accounts] <account>\<group>\<n>\localPath`, version 33.0.0 and later; group is `Folders`, `Multifolders` or `FoldersWithPlaceholders`. File [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/configfile.html]; field [recall].
- Config: `~/Library/Preferences/Nextcloud/nextcloud.cfg` (ini), roots in `[Accounts] <account>\<group>\<n>\localPath`, versions before 33.0.0; group is `Folders`, `Multifolders` or `FoldersWithPlaceholders`. File [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/configfile.html]; field [recall].
- Marker: `.sync_*.db`, the hidden sync journal in the folder of every account; `*` is a hash. [docs: https://docs.nextcloud.com/server/stable/admin_manual/desktop/troubleshooting.html]
- Trap, unlisted root: An account can have more than one folder sync connection, so there can be roots besides the default folder. [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/usage.html]
- Trap, unlisted root: With the File Provider extension enabled, an account appears as a location in the Finder sidebar, and macOS decides where its files are on disk. [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/macosfileprovider.html]
- Trap, online-only files: With the File Provider extension, a file can appear in Finder before it is downloaded. [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/macosfileprovider.html]

### Windows

- Location: `%USERPROFILE%/Nextcloud`, the default local folder. [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/installation.html]
- Config: `%APPDATA%/Nextcloud/nextcloud.cfg` (ini), roots in `[Accounts] <account>\<group>\<n>\localPath`, group is `Folders`, `Multifolders` or `FoldersWithPlaceholders`. File [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/configfile.html]; field [recall].
- Marker: `.sync_*.db`, the hidden sync journal in the folder of every account; `*` is a hash. [docs: https://docs.nextcloud.com/server/stable/admin_manual/desktop/troubleshooting.html]
- Trap, unlisted root: An account can have more than one folder sync connection, so there can be roots besides the default folder. [docs: https://docs.nextcloud.com/server/stable/user_manual/en/desktop/usage.html]
- Trap, online-only files: With virtual file support enabled, files can be placeholders that are downloaded only when opened. [recall]

## Dropbox

The Dropbox desktop app, for Linux, macOS and Windows. On macOS 12.5 and later it can run on Apple's File Provider, which moves the Dropbox folder into `~/Library/CloudStorage`; some lines below apply only with or without it.

### Linux

- Location: `~/Dropbox`, a personal account. [docs: https://help.dropbox.com/installs/locate-dropbox-folder]
- Location: `~/* Dropbox`, a team account, named after the team. [docs: https://help.dropbox.com/delete-restore/cache-folder]
- Location: `~/Dropbox (*)`, a name in brackets, such as `Dropbox (Personal)`, when a team account is linked. [docs: https://help.dropbox.com/delete-restore/cache-folder]
- Config: `~/.dropbox/info.json` (json), roots in `personal.path, business.path`, one object per linked account. File [docs: https://help.dropbox.com/installs/locate-dropbox-folder]; field [docs: https://help.dropbox.com/installs/locate-dropbox-folder].
- Marker: `.dropbox.cache`, a hidden cache folder in the root. [docs: https://help.dropbox.com/delete-restore/cache-folder]
- Marker: `.dropbox`, hidden; also in shared folders inside the root, so it marks a place inside Dropbox. [recall]

### macOS

- Location: `~/Library/CloudStorage/Dropbox`, Dropbox on File Provider. [docs: https://help.dropbox.com/installs/advanced-reinstall]
- Location: `~/Library/CloudStorage/Dropbox *`, one folder per account on File Provider when several are linked; the help page's examples are `Dropbox - Personal` and `Dropbox – Work Team`. [docs: https://help.dropbox.com/installs/fix-domain-conflict-on-mac]
- Location: `~/Dropbox`, a personal account, without File Provider. [docs: https://help.dropbox.com/account-access/paired-account-folder-path]
- Location: `~/* Dropbox`, a team account, named after the team, without File Provider. [docs: https://help.dropbox.com/delete-restore/cache-folder]
- Location: `~/Dropbox (*)`, a name in brackets, such as `Dropbox (Personal)`, when a team account is linked, without File Provider. [docs: https://help.dropbox.com/account-access/paired-account-folder-path]
- Config: `~/.dropbox/info.json` (json), roots in `personal.path, business.path`, one object per linked account. File [docs: https://help.dropbox.com/installs/locate-dropbox-folder]; field [docs: https://help.dropbox.com/installs/locate-dropbox-folder].
- Marker: `.dropbox.cache`, a hidden cache folder in the root, without File Provider only. [docs: https://help.dropbox.com/delete-restore/cache-folder]
- Marker: `.dropbox`, hidden; also in shared folders inside the root, so it marks a place inside Dropbox. [docs: https://help.dropbox.com/installs/hidden-folder]
- Trap, online-only files: On File Provider, files not marked available offline can be made online-only automatically when the disk is low on space. [docs: https://help.dropbox.com/installs/macos-support-for-expected-changes]
- Trap, linked path: If the Dropbox folder is renamed, Dropbox leaves a hidden link with the old name that leads into the renamed folder. [docs: https://help.dropbox.com/installs/hidden-folder]
- Trap, unlisted root: Dropbox Backup can back up any folder in the home folder without moving it into the Dropbox folder. [docs: https://help.dropbox.com/organize/dropbox-backup]
- Trap, redirected folders: Older versions of Dropbox Backup moved backed-up folders, such as Desktop and Documents, into the Dropbox folder. [docs: https://help.dropbox.com/organize/dropbox-backup]

### Windows

- Location: `%USERPROFILE%/Dropbox`, a personal account. [docs: https://help.dropbox.com/account-access/paired-account-folder-path]
- Location: `%USERPROFILE%/* Dropbox`, a team account, named after the team. [docs: https://help.dropbox.com/delete-restore/cache-folder]
- Location: `%USERPROFILE%/Dropbox (*)`, a name in brackets, such as `Dropbox (Personal)`, when a team account is linked. [docs: https://help.dropbox.com/account-access/paired-account-folder-path]
- Config: `%APPDATA%/Dropbox/info.json` (json), roots in `personal.path, business.path`, one object per linked account. File [docs: https://help.dropbox.com/installs/locate-dropbox-folder]; field [docs: https://help.dropbox.com/installs/locate-dropbox-folder].
- Config: `%LOCALAPPDATA%/Dropbox/info.json` (json), roots in `personal.path, business.path`, one object per linked account. File [docs: https://help.dropbox.com/installs/locate-dropbox-folder]; field [docs: https://help.dropbox.com/installs/locate-dropbox-folder].
- Marker: `.dropbox.cache`, a hidden cache folder in the root. [docs: https://help.dropbox.com/delete-restore/cache-folder]
- Marker: `.dropbox`, hidden; also in shared folders inside the root, so it marks a place inside Dropbox. [docs: https://help.dropbox.com/installs/hidden-folder]
- Trap, linked path: If the Dropbox folder is renamed, Dropbox leaves a hidden link with the old name that leads into the renamed folder. [docs: https://help.dropbox.com/installs/hidden-folder]
- Trap, unlisted root: Dropbox Backup can back up any folder in the home folder without moving it into the Dropbox folder. [docs: https://help.dropbox.com/organize/dropbox-backup]
- Trap, redirected folders: Older versions of Dropbox Backup moved backed-up folders, such as Desktop and Documents, into the Dropbox folder. [docs: https://help.dropbox.com/organize/dropbox-backup]
- Trap, online-only files: Files can be made online-only, leaving a placeholder on disk. [recall]

## OneDrive

Microsoft's OneDrive app, for macOS and Windows; Microsoft makes no Linux version. On macOS 12.1 and later it runs on Apple's File Provider, which moved its folder into `~/Library/CloudStorage`. The macOS facts marked [docs] come from Microsoft's OneDrive blog rather than its reference pages.

### macOS

- Location: `~/Library/CloudStorage/OneDrive-Personal`, a personal account, macOS 12.1 and later. [docs: https://techcommunity.microsoft.com/blog/onedriveblog/inside-the-new-files-on-demand-experience-on-macos/3058922]
- Location: `~/Library/CloudStorage/OneDrive-*`, work or school accounts and synced libraries, named after the organisation. [recall]
- Location: `~/OneDrive`, the usual folder before the move to `~/Library/CloudStorage`. [recall]
- Location: `~/OneDrive - *`, a work or school account before the move, named after the organisation. [recall]
- Trap, linked path: After the move to `~/Library/CloudStorage`, the folder chosen at setup, such as `~/OneDrive`, becomes a link to the new root. [docs: https://techcommunity.microsoft.com/blog/onedriveblog/inside-the-new-files-on-demand-experience-on-macos/3058922]
- Trap, online-only files: With Files On-Demand, files can be online-only. [docs: https://learn.microsoft.com/en-us/sharepoint/files-on-demand-mac]
- Trap, redirected folders: Folder Backup can move the Desktop and Documents folders into OneDrive. [docs: https://learn.microsoft.com/en-us/sharepoint/deploy-and-configure-on-macos]

### Windows

- Location: `%OneDrive%`, set by the OneDrive app to an account's folder. [recall]
- Location: `%OneDriveConsumer%`, set by the OneDrive app to the personal account's folder. [recall]
- Location: `%OneDriveCommercial%`, set by the OneDrive app to the work or school account's folder. [recall]
- Location: `%USERPROFILE%/OneDrive`, a personal account. [recall]
- Location: `%USERPROFILE%/OneDrive - *`, a work or school account, named after the organisation. [docs: https://learn.microsoft.com/en-us/sharepoint/use-group-policy]
- Config: `HKCU/Software/Microsoft/OneDrive/Accounts/Personal` (registry), roots in `UserFolder`, the personal account. File [recall]; field [recall].
- Config: `HKCU/Software/Microsoft/OneDrive/Accounts/Business*` (registry), roots in `UserFolder`, one key per work or school account: `Business1`, `Business2` and so on. File [recall]; field [recall].
- Config: `HKCU/Software/SyncEngines/Providers/OneDrive/*` (registry), roots in `MountPoint`, one key per synced library, SharePoint libraries outside the OneDrive folder included. File [recall]; field [recall].
- Trap, redirected folders: Known Folder Move can redirect Desktop, Documents, Pictures, Screenshots and Camera Roll into OneDrive. [docs: https://learn.microsoft.com/en-us/sharepoint/redirect-known-folders]
- Trap, online-only files: Files On-Demand is on by default from OneDrive build 23.066, so files can be online-only. [docs: https://support.microsoft.com/en-us/onedrive/save-disk-space-with-onedrive-files-on-demand-for-windows]
- Trap, unlisted root: An administrator can change the name and the parent folder of a work or school account's folder by policy (`CustomSyncRootFolderName`, `DefaultRootDir`). [docs: https://learn.microsoft.com/en-us/sharepoint/use-group-policy]
- Trap, unlisted root: Synced SharePoint libraries can sit outside the OneDrive folder, in a folder named after the organisation. [recall]

## iCloud Drive

Built into macOS, and the iCloud for Windows app; Apple makes no Linux version. Apple's user documentation does not give the macOS folder paths, so they are [recall].

### macOS

- Location: `~/Library/Mobile Documents/com~apple~CloudDocs`, the iCloud Drive folder. [recall]
- Location: `~/Library/Mobile Documents`, holds the iCloud Drive folder and each app's iCloud folder, all of them synced. [recall]
- Trap, redirected folders: Desktop & Documents Folders stores the Desktop and Documents folders in iCloud Drive. [docs: https://support.apple.com/en-us/109344]
- Trap, online-only files: Optimize Mac Storage lets the Mac keep documents only in iCloud when space is needed. [docs: https://support.apple.com/guide/mac-help/store-files-in-icloud-drive-mchle5a61431/mac]
- Trap, online-only files: Before macOS 14, a file kept only in iCloud appears on disk as a hidden stub whose name ends in `.icloud`. [recall]
  *(Note beside the original, 2026-12-14, by an agent for the main Claude session: M2's slice 4, its plan's sub-step 8 (`docs/plan-m2-slice4.md`), under the main Claude session's decision E2 of 2026-12-14. The vault's engine never sees this stub: no reader considers a name that begins with "." (`docs/format-spec.md`, F-016 and F-017), so a segment of a vault that this device merged and that iCloud keeps only so counts as missing, and planning turns report-only at once until the file is downloaded again, a residual recorded beside the plan's sub-step 8 and beside F-222; the engine's wait for a placeholder that wraps a segment's name covers only a visible "<name>.icloud", which is not known to be iCloud's. M3's work on sync clients' placeholders takes it up.)*
  *(Note beside the note above, 2026-12-31, by an agent for the main Claude session: the owner's answer of 2026-12-31 to the slice 5 plan's question P-35, its addition (decision J98), as the main Claude session's decision J99 of that date builds it. The engine now sees this stub in the shard folders of `log/` it lists, its name only, never its bytes, and counts it as a place that could hold one of this device's own segments that it waits for, so that the segment's number is not given up and its wait does not end while the stub stands (`docs/format-spec.md`, the note of this date beside F-017); for a segment of the vault that this device merged, the residual above stands by decision E2.)*
  *(Note beside the note above, 2027-01-01, by an agent for the main Claude session: within a session only, and, for a segment that this device wrote in that session, for at most 24 hours after the engine first found it out of its view; the engine keeps no record of the stub across a restart, so a pending segment's number is given up when the next open of the vault cannot list the stub's folder and that folder's name does not begin with the segment's shard name (`docs/format-spec.md`, the note of 2027-01-01 beside F-017).)*

### Windows

- Location: `%USERPROFILE%/iCloud Drive`, the default folder. [docs: https://support.apple.com/guide/icloud-windows/set-up-icloud-drive-icw0144825a5/icloud]
- Location: `%USERPROFILE%/iCloudDrive`, the folder's name in older versions of iCloud for Windows. [recall]
- Trap, unlisted root: From iCloud for Windows 14, the person can keep iCloud Drive in another folder. [docs: https://support.apple.com/guide/icloud-windows/set-up-icloud-drive-icw0144825a5/icloud]
- Trap, online-only files: Only files under 1 MB are downloaded automatically, so a larger file can be a placeholder. [docs: https://support.apple.com/guide/icloud-windows/set-up-icloud-drive-icw0144825a5/icloud]

## Google Drive

Google Drive for desktop, for macOS and Windows; Google makes no Linux version. On macOS 12.1 and later it runs on Apple's File Provider.

### macOS

- Location: `~/Library/CloudStorage/GoogleDrive-*`, File Provider, macOS 12.1 and later, one folder per account; Google documents the `~/Library/CloudStorage` part only. [recall]
- Location: `/Volumes/GoogleDrive`, the default streaming location before File Provider. [docs: https://support.google.com/drive/answer/12178485]
- Marker: `.shortcut-targets-by-id`, a hidden folder at the top of the streamed drive. [recall]
- Marker: `.tmp.drivedownload`, a hidden folder in a mirrored My Drive folder. [recall]
- Marker: `.tmp.driveupload`, a hidden folder in a mirrored My Drive folder. [recall]
- Trap, unlisted root: In mirror mode, My Drive is kept in a folder the person chooses. [docs: https://support.google.com/drive/answer/13401938]
- Trap, redirected folders: The Desktop and other folders on the computer can be mirrored to Drive where they are. [docs: https://support.google.com/drive/answer/13401938]
- Trap, online-only files: Streamed files are available only online unless made available offline. [docs: https://support.google.com/drive/answer/13401938]

### Windows

- Location: `G:`, the virtual drive used for streaming, G being the default letter. [docs: https://support.google.com/drive/answer/2565956?co=GENIE.Platform%3DDesktop]
- Location: `%USERPROFILE%/My Drive`, My Drive in mirror mode. [recall]
- Config: `HKCU/Software/Google/DriveFS` (registry), roots in `DefaultMountPoint`, the user's setting, a drive letter or a folder path. File [docs: https://knowledge.workspace.google.com/admin/drive/advanced-drive-for-desktop-configuration]; field [docs: https://knowledge.workspace.google.com/admin/drive/advanced-drive-for-desktop-configuration].
- Config: `HKLM/Software/Google/DriveFS` (registry), roots in `DefaultMountPoint`, the host-wide setting. File [docs: https://knowledge.workspace.google.com/admin/drive/advanced-drive-for-desktop-configuration]; field [docs: https://knowledge.workspace.google.com/admin/drive/advanced-drive-for-desktop-configuration].
- Config: `HKLM/Software/Policies/Google/DriveFS` (registry), roots in `DefaultMountPoint`, the administrator's override. File [docs: https://knowledge.workspace.google.com/admin/drive/advanced-drive-for-desktop-configuration]; field [docs: https://knowledge.workspace.google.com/admin/drive/advanced-drive-for-desktop-configuration].
- Marker: `.shortcut-targets-by-id`, a hidden folder at the top of the streamed drive. [recall]
- Marker: `.tmp.drivedownload`, a hidden folder in a mirrored My Drive folder. [recall]
- Marker: `.tmp.driveupload`, a hidden folder in a mirrored My Drive folder. [recall]
- Trap, virtual drive: Streaming puts Drive on a virtual drive, G: by default or the next free letter, rather than in a folder under the home folder. [docs: https://support.google.com/drive/answer/2565956?co=GENIE.Platform%3DDesktop]
- Trap, unlisted root: The person can stream to a folder instead of a drive letter, or choose another letter. [docs: https://support.google.com/drive/answer/13470231]
- Trap, unlisted root: In mirror mode, My Drive is kept in a folder the person chooses. [docs: https://support.google.com/drive/answer/13401938]
- Trap, redirected folders: The Desktop and other folders on the computer can be mirrored to Drive where they are. [docs: https://support.google.com/drive/answer/13401938]
- Trap, online-only files: Streamed files are available only online unless made available offline. [docs: https://support.google.com/drive/answer/13401938]

## Syncthing

Syncthing, for Linux, macOS and Windows (and other systems this table does not cover). Its roots are whatever folders the person adds, and its `config.xml` lists them all.

### Linux

- Location: `~/Sync`, the Default Folder made at first start. [docs: https://docs.syncthing.net/intro/getting-started.html]
- Config: `$XDG_STATE_HOME/syncthing/config.xml` (xml), roots in `/configuration/folder/@path`, version 1.27.0 and later; one `folder` element per root; the `folder` inside `defaults` is a template, not a root. File [docs: https://docs.syncthing.net/users/config.html]; field [docs: https://docs.syncthing.net/users/config.html].
- Config: `$XDG_CONFIG_HOME/syncthing/config.xml` (xml), roots in `/configuration/folder/@path`, installations from before version 1.27.0; one `folder` element per root; the `folder` inside `defaults` is a template, not a root. File [docs: https://docs.syncthing.net/users/config.html]; field [docs: https://docs.syncthing.net/users/config.html].
- Marker: `.stfolder`, a folder by default; the advanced setting Marker Name can name another file or folder. [docs: https://docs.syncthing.net/users/faq.html]
- Trap, unlisted root: The person can add folders at any path; `config.xml` has a `folder` element for each. [docs: https://docs.syncthing.net/users/config.html]
- Trap, unlisted root: The configuration folder moves with the `--config` or `--home` options or the `STCONFDIR` or `STHOMEDIR` variables. [docs: https://docs.syncthing.net/users/config.html]

### macOS

- Location: `~/Sync`, the Default Folder made at first start. [docs: https://docs.syncthing.net/intro/getting-started.html]
- Config: `~/Library/Application Support/Syncthing/config.xml` (xml), roots in `/configuration/folder/@path`, one `folder` element per root; the `folder` inside `defaults` is a template, not a root. File [docs: https://docs.syncthing.net/users/config.html]; field [docs: https://docs.syncthing.net/users/config.html].
- Marker: `.stfolder`, a folder by default; the advanced setting Marker Name can name another file or folder. [docs: https://docs.syncthing.net/users/faq.html]
- Trap, unlisted root: The person can add folders at any path; `config.xml` has a `folder` element for each. [docs: https://docs.syncthing.net/users/config.html]
- Trap, unlisted root: The configuration folder moves with the `--config` or `--home` options or the `STCONFDIR` or `STHOMEDIR` variables. [docs: https://docs.syncthing.net/users/config.html]

### Windows

- Location: `%USERPROFILE%/Sync`, the Default Folder made at first start. [docs: https://docs.syncthing.net/intro/getting-started.html]
- Config: `%LOCALAPPDATA%/Syncthing/config.xml` (xml), roots in `/configuration/folder/@path`, one `folder` element per root; the `folder` inside `defaults` is a template, not a root. File [docs: https://docs.syncthing.net/users/config.html]; field [docs: https://docs.syncthing.net/users/config.html].
- Marker: `.stfolder`, a folder by default; the advanced setting Marker Name can name another file or folder. [docs: https://docs.syncthing.net/users/faq.html]
- Trap, unlisted root: The person can add folders at any path; `config.xml` has a `folder` element for each. [docs: https://docs.syncthing.net/users/config.html]
- Trap, unlisted root: The configuration folder moves with the `--config` or `--home` options or the `STCONFDIR` or `STHOMEDIR` variables. [docs: https://docs.syncthing.net/users/config.html]

## Not covered

These are the residual of design claim C5: places that upload files but that this table gives no way to find.

- Every sync or backup program not listed above, such as Box, pCloud, MEGA, Proton Drive or rclone.
- OneDrive, iCloud Drive and Google Drive on Linux, where their vendors make no app; third-party Linux clients for those services are not covered.
- Folders backed up where they are: Dropbox Backup's folders, folders mirrored by Google Drive, and iCloud Drive kept in another folder by iCloud for Windows 14 or later. Each is a trap above, and no location, configuration or marker here lists them.
- How to tell whether a redirected-folders trap is in effect on a given computer (iCloud's Desktop & Documents Folders, OneDrive's Known Folder Move or Folder Backup, older Dropbox Backup). On Windows, asking the system where the Desktop and Documents folders really are, then checking that path against the detected roots, should cover OneDrive [recall]; nothing is recorded for macOS.

## For the owner to check or decide

1. Check the facts marked [recall]. The ones with no [docs] fact covering the same ground matter most: the iCloud Drive folders on macOS; OneDrive's environment variables and registry values on Windows; the field names inside Nextcloud's `nextcloud.cfg`; Google Drive's mirror folder and marker folders; and the `GoogleDrive-*` folder name on macOS.
2. Decide whether M3 should also treat every folder directly inside `~/Library/CloudStorage` on macOS as a sync root, whatever its name. Dropbox, OneDrive and Google Drive document that their File Provider folders live there (sources above), and other File Provider clients would be caught too. This is a proposal, not part of the table.
3. Decide whether M3 should also read Windows' own list of registered sync roots (the Cloud Files API). Microsoft documents that each registered root has an ID of the form `[Storage Provider ID]![Windows SID]![Account ID]`, such as `OneDrive!S-1-1234!Personal` [docs: https://learn.microsoft.com/en-us/uwp/api/windows.storage.provider.storageprovidersyncrootinfo.id]. Where Windows keeps that list (the registry key `HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Explorer/SyncRootManager`) and whether Go can read it without cgo are [recall] and unchecked. This is a proposal, not part of the table.
4. Confirm that refusing plaintext anywhere in `~/Library/Mobile Documents` on macOS, not only in the iCloud Drive folder, is wanted: apps' iCloud folders live there too.
