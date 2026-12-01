---
title: "Stordiag.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Stordiag.exe

Storage diagnostic tool

## How attackers use it
- **Execute** (T1218): Once executed, Stordiag.exe will execute schtasks.exe systeminfo.exe and fltmc.exe - if stordiag.exe is copied to a folder and an arbitrary executable is renamed to one of these names, stordiag.exe will execute it.
  `stordiag.exe`
- **Execute** (T1218): Once executed, Stordiag.exe will execute schtasks.exe and powershell.exe - if stordiag.exe is copied to a folder and an arbitrary executable is renamed to one of these names, stordiag.exe will execute it.
  `stordiag.exe`

## Normal locations
- `c:\windows\system32\stordiag.exe`
- `c:\windows\syswow64\stordiag.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
