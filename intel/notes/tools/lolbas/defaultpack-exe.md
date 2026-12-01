---
title: "DefaultPack.EXE (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# DefaultPack.EXE

This binary can be downloaded along side multiple software downloads on the Microsoft website. It gets downloaded when the user forgets to uncheck the option to set Bing as the default search provider.

## How attackers use it
- **Execute** (T1218): Use DefaultPack.EXE to execute arbitrary binaries, with added argument support.
  `DefaultPack.EXE /C:"{CMD}"`

## Normal locations
- `C:\Program Files (x86)\Microsoft\DefaultPack\DefaultPack.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
