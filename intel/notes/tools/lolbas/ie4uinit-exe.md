---
title: "Ie4uinit.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Ie4uinit.exe

Executes commands from a specially prepared ie4uinit.inf file.

## How attackers use it
- **Execute** (T1218): Executes commands from a specially prepared ie4uinit.inf file.
  `ie4uinit.exe -BaseSettings`

## Normal locations
- `c:\windows\system32\ie4uinit.exe`
- `c:\windows\sysWOW64\ie4uinit.exe`
- `c:\windows\system32\ieuinit.inf`
- `c:\windows\sysWOW64\ieuinit.inf`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
