---
title: "Vshadow.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Vshadow.exe

VShadow is a command-line tool that can be used to create and manage volume shadow copies.

## How attackers use it
- **Execute** (T1202): Executes specified executable from vshadow.exe.
  `vshadow.exe -nw -exec={PATH_ABSOLUTE:.exe} C:`

## Normal locations
- `C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\vshadow.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
