---
title: "Dump64.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, dump]
---
# Dump64.exe

Memory dump tool that comes with Microsoft Visual Studio

## How attackers use it
- **Dump** (T1003.001): Creates a memory dump of the LSASS process.
  `dump64.exe {PID} out.dmp`

## Normal locations
- `C:\Program Files (x86)\Microsoft Visual Studio\Installer\Feedback\dump64.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
