---
title: "fltMC.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, tamper]
---
# fltMC.exe

Filter Manager Control Program used by Windows

## How attackers use it
- **Tamper** (T1562.001): Unloads a driver used by security agents
  `fltMC.exe unload SysmonDrv`

## Normal locations
- `C:\Windows\System32\fltMC.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
