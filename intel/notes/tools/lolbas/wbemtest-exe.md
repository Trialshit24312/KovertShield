---
title: "wbemtest.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# wbemtest.exe

WMI/WBEM Test Binary

## How attackers use it
- **Execute** (T1047): Execute arbitary commands through WMI through a GUI managment interface for Web Based Enterprise Management testing (WBEM). Uses WMI to Create and instance of a Win32_Process WMI class with a commandline argument of the target command to spawn. Spawns a GUI so it requires interactive access. For a demo, see link to blog in resources.
  `wbemtest.exe`

## Normal locations
- `c:\windows\system32\wbem\wbemtest.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
