---
title: "Dfshim.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass]
---
# Dfshim.dll

ClickOnce engine in Windows used by .NET

## How attackers use it
- **AWL Bypass** (T1127.002): Executes click-once-application from URL (trampoline for Dfsvc.exe, DotNet ClickOnce host)
  `rundll32.exe dfshim.dll,ShOpenVerbApplication {REMOTEURL}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\Dfsvc.exe`
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\Dfsvc.exe`
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\Dfsvc.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Dfsvc.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
