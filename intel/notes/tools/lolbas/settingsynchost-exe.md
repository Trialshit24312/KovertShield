---
title: "SettingSyncHost.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# SettingSyncHost.exe

Host Process for Setting Synchronization

## How attackers use it
- **Execute** (T1218): Execute file specified in %COMSPEC%
  `SettingSyncHost -LoadAndRunDiagScript {PATH:.exe}`
- **Execute** (T1218): Execute a batch script in the background (no window ever pops up) which can be subverted to running arbitrary programs by setting the current working directory to %TMP% and creating files such as reg.bat/reg.exe in that directory thereby causing them to execute instead of the ones in C:\Windows\System32.
  `SettingSyncHost -LoadAndRunDiagScriptNoCab {PATH:.bat}`

## Normal locations
- `C:\Windows\System32\SettingSyncHost.exe`
- `C:\Windows\SysWOW64\SettingSyncHost.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
