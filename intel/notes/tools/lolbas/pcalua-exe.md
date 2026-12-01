---
title: "Pcalua.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Pcalua.exe

Program Compatibility Assistant

## How attackers use it
- **Execute** (T1202): Open the target .EXE using the Program Compatibility Assistant.
  `pcalua.exe -a {PATH:.exe}`
- **Execute** (T1202): Open the target .DLL file with the Program Compatibilty Assistant.
  `pcalua.exe -a {PATH_SMB:.dll}`
- **Execute** (T1202): Open the target .CPL file with the Program Compatibility Assistant.
  `pcalua.exe -a {PATH_ABSOLUTE:.cpl} -c Java`

## Normal locations
- `C:\Windows\System32\pcalua.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
