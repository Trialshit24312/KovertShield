---
title: "Wab.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Wab.exe

Windows address book manager

## How attackers use it
- **Execute** (T1218): Change HKLM\Software\Microsoft\WAB\DLLPath and execute DLL of choice
  `wab.exe`

## Normal locations
- `C:\Program Files\Windows Mail\wab.exe`
- `C:\Program Files (x86)\Windows Mail\wab.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
