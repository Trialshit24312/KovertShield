---
title: "Hh.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, execute]
---
# Hh.exe

Binary used for processing chm files in Windows

## How attackers use it
- **Download** (T1105): Open the target batch script with HTML Help.
  `HH.exe {REMOTEURL:.bat}`
- **Execute** (T1218.001): Executes specified executable with HTML Help.
  `HH.exe {PATH_ABSOLUTE:.exe}`
- **Execute** (T1218.001): Executes a remote .chm file which can contain commands.
  `HH.exe {REMOTEURL:.chm}`

## Normal locations
- `C:\Windows\hh.exe`
- `C:\Windows\SysWOW64\hh.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
