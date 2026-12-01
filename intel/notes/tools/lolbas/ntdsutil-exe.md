---
title: "ntdsutil.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, dump]
---
# ntdsutil.exe

Command line utility used to export Active Directory.

## How attackers use it
- **Dump** (T1003.003): Dump NTDS.dit into folder
  `ntdsutil.exe "ac i ntds" "ifm" "create full c:\" q q`

## Normal locations
- `C:\Windows\System32\ntdsutil.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
