---
title: "Procdump.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Procdump.exe

SysInternals Memory Dump Tool

## How attackers use it
- **Execute** (T1202): Loads the specified DLL where DLL is configured with a 'MiniDumpCallbackRoutine' exported function. Valid process must be provided as dump still created.
  `procdump.exe -md {PATH:.dll} explorer.exe`
- **Execute** (T1202): Loads the specified DLL where configured with DLL_PROCESS_ATTACH execution, process argument can be arbitrary.
  `procdump.exe -md {PATH:.dll} foobar`

## Normal locations
- `no default`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
