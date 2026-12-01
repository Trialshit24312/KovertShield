---
title: "write.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# write.exe

Windows Write

## How attackers use it
- **Execute** (T1218): Executes a binary provided in default value of `HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths\wordpad.exe`.
  `write.exe`

## Normal locations
- `C:\Windows\write.exe`
- `C:\Windows\System32\write.exe`
- `C:\Windows\SysWOW64\write.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
