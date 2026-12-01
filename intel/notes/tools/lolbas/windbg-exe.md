---
title: "WinDbg.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# WinDbg.exe

Windows Debugger for advanced user-mode and kernel-mode debugging.

## How attackers use it
- **Execute** (T1127): Launches a command line through the debugging process; optionally add `-G` to exit the debugger automatically.
  `windbg.exe -g {CMD}`

## Normal locations
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\windbg.exe`
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\windbg.exe`
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\arm\windbg.exe`
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\windbg.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
