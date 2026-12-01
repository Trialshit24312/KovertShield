---
title: "Diskshadow.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, dump, execute]
---
# Diskshadow.exe

Diskshadow.exe is a tool that exposes the functionality offered by the volume shadow copy Service (VSS).

## How attackers use it
- **Dump** (T1003.003): Execute commands using diskshadow.exe from a prepared diskshadow script.
  `diskshadow.exe /s {PATH:.txt}`
- **Execute** (T1202): Execute commands using diskshadow.exe to spawn child process
  `diskshadow> exec {PATH:.exe}`

## Normal locations
- `C:\Windows\System32\diskshadow.exe`
- `C:\Windows\SysWOW64\diskshadow.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
