---
title: "WorkFolders.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# WorkFolders.exe

Work Folders

## How attackers use it
- **Execute** (T1218): Execute `control.exe` in the current working directory
  `WorkFolders`
- **Execute** (T1218): `WorkFolders` attempts to execute `control.exe`. By modifying the default value of the App Paths registry key for `control.exe` in `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\control.exe`, an attacker can achieve proxy execution.
  `WorkFolders`

## Normal locations
- `C:\Windows\System32\WorkFolders.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
