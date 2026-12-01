---
title: "vsjitdebugger.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# vsjitdebugger.exe

Just-In-Time (JIT) debugger included with Visual Studio

## How attackers use it
- **Execute** (T1127): Executes specified executable as a subprocess of Vsjitdebugger.exe.
  `Vsjitdebugger.exe {PATH:.exe}`

## Normal locations
- `c:\windows\system32\vsjitdebugger.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
