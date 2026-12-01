---
title: "Pcwrun.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Pcwrun.exe

Program Compatibility Wizard

## How attackers use it
- **Execute** (T1218): Open the target .EXE file with the Program Compatibility Wizard.
  `Pcwrun.exe {PATH_ABSOLUTE:.exe}`
- **Execute** (T1202): Leverage the MSDT follina vulnerability through Pcwrun to execute arbitrary commands and binaries. Note that this specific technique will not work on a patched system with the June 2022 Windows Security update.
  `Pcwrun.exe /../../$(calc).exe`

## Normal locations
- `C:\Windows\System32\pcwrun.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
