---
title: "XBootMgrSleep.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# XBootMgrSleep.exe

Windows Performance Toolkit binary used for tracing and analyzing system performance during sleep and resume transitions.

## How attackers use it
- **Execute** (T1202): Execute executable via XBootMgrSleep, with a 1 second (=1000 milliseconds) delay. Alternatively, it is also possible to replace the delay with any string for immediate execution.
  `xbootmgrsleep.exe 1000 {PATH:.exe}`

## Normal locations
- `C:\Program Files\Windows Kits\10\Windows Performance Toolkit\xbootmgrsleep.exe`
- `C:\Program Files (x86)\Windows Kits\10\Windows Performance Toolkit\xbootmgrsleep.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
