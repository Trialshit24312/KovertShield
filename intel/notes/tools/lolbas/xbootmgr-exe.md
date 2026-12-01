---
title: "XBootMgr.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# XBootMgr.exe

Windows Performance Toolkit binary used to start performance traces.

## How attackers use it
- **Execute** (T1202): Executes an executable after the trace is complete using the callBack parameter.
  `xbootmgr.exe -trace "{boot|hibernate|standby|shutdown|rebootCycle}" -callBack {PATH:.exe}`
- **Execute** (T1202): Executes an executable before each trace run using the preTraceCmd parameter.
  `xbootmgr.exe -trace "{boot|hibernate|standby|shutdown|rebootCycle}" -preTraceCmd {PATH:.exe}`

## Normal locations
- `C:\Program Files\Windows Kits\10\Windows Performance Toolkit\xbootmgr.exe`
- `C:\Program Files (x86)\Windows Kits\10\Windows Performance Toolkit\xbootmgr.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
