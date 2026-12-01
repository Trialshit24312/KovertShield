---
title: "iediagcmd.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# iediagcmd.exe

Diagnostics Utility for Internet Explorer

## How attackers use it
- **Execute** (T1218): Executes binary that is pre-planted at C:\test\system32\netsh.exe.
  `set windir=c:\test& cd "C:\Program Files\Internet Explorer\" & iediagcmd.exe /out:{PATH_ABSOLUTE:.cab}`

## Normal locations
- `C:\Program Files\Internet Explorer\iediagcmd.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
