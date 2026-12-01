---
title: "OneDriveStandaloneUpdater.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# OneDriveStandaloneUpdater.exe

OneDrive Standalone Updater

## How attackers use it
- **Download** (T1105): Download a file from the web address specified in `HKCU\Software\Microsoft\OneDrive\UpdateOfficeConfig\UpdateRingSettingURLFromOC`. `ODSUUpdateXMLUrlFromOC` and `UpdateXMLUrlFromOC` must be equal to non-empty string values in that same registry key. `UpdateOfficeConfigTimestamp` is a UNIX epoch time which must be set to a large QWORD such as 99999999999 (in decimal) to indicate the URL cache is good. The downloaded file will be in `%localappdata%\OneDrive\StandaloneUpdater\PreSignInSettingsConfig.json`.
  `OneDriveStandaloneUpdater`

## Normal locations
- `C:\Users\<username>\AppData\Local\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe`
- `C:\Program Files\Microsoft OneDrive\OneDriveStandaloneUpdater.exe`
- `C:\Program Files (x86)\Microsoft OneDrive\OneDriveStandaloneUpdater.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
