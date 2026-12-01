---
title: "Explorer.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Explorer.exe

Binary used for managing files and system components within Windows

## How attackers use it
- **Execute** (T1202): Execute specified .exe with the parent process spawning from a new instance of explorer.exe
  `explorer.exe /root,"{PATH_ABSOLUTE:.exe}"`
- **Execute** (T1202): Execute notepad.exe with the parent process spawning from a new instance of explorer.exe
  `explorer.exe {PATH_ABSOLUTE:.exe}`

## Normal locations
- `C:\Windows\explorer.exe`
- `C:\Windows\SysWOW64\explorer.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
