---
title: "Ntsd.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Ntsd.exe

Symbolic Debugger for Windows.

## How attackers use it
- **Execute** (T1127): Launches command through the debugging process; optionally add `-G` to exit the debugger automatically.
  `ntsd.exe -g {CMD}`

## Normal locations
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\ntsd.exe`
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\ntsd.exe`
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\arm\ntsd.exe`
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\arm64\ntsd.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
