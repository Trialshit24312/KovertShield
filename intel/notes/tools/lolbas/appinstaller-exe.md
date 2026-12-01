---
title: "AppInstaller.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# AppInstaller.exe

Tool used for installation of AppX/MSIX applications on Windows 10

## How attackers use it
- **Download** (T1105): AppInstaller.exe is spawned by the default handler for the URI, it attempts to load/install a package from the URL and is saved in INetCache.
  `start ms-appinstaller://?source={REMOTEURL:.exe}`

## Normal locations
- `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.11.2521.0_x64__8wekyb3d8bbwe\AppInstaller.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
