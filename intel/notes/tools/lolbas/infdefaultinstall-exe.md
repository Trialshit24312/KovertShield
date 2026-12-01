---
title: "Infdefaultinstall.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Infdefaultinstall.exe

Binary used to perform installation based on content inside inf files

## How attackers use it
- **Execute** (T1218): Executes SCT script using scrobj.dll from a command in entered into a specially prepared INF file.
  `InfDefaultInstall.exe {PATH:.inf}`

## Normal locations
- `C:\Windows\System32\Infdefaultinstall.exe`
- `C:\Windows\SysWOW64\Infdefaultinstall.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
