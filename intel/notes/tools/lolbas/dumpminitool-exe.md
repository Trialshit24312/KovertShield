---
title: "DumpMinitool.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, dump]
---
# DumpMinitool.exe

Dump tool part Visual Studio 2022

## How attackers use it
- **Dump** (T1003.001): Creates a memory dump of the lsass process
  `DumpMinitool.exe --file {PATH_ABSOLUTE} --processId 1132 --dumpType Full`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\Extensions\TestPlatform\Extensions\DumpMinitool.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
