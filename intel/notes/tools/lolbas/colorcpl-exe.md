---
title: "Colorcpl.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, copy]
---
# Colorcpl.exe

Binary that handles color management

## How attackers use it
- **Copy** (T1036.005): Copies the referenced file to C:\Windows\System32\spool\drivers\color\.
  `colorcpl {PATH}`

## Normal locations
- `C:\Windows\System32\colorcpl.exe`
- `C:\Windows\SysWOW64\colorcpl.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
