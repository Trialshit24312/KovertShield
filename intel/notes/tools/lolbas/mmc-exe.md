---
title: "Mmc.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, execute, uac-bypass]
---
# Mmc.exe

Load snap-ins to locally and remotely manage Windows systems

## How attackers use it
- **Execute** (T1218.014): Launch a 'backgrounded' MMC process and invoke a COM payload
  `mmc.exe -Embedding {PATH_ABSOLUTE:.msc}`
- **UAC Bypass** (T1218.014): Load an arbitrary payload DLL by configuring COR Profiler registry settings and launching MMC to bypass UAC.
  `mmc.exe gpedit.msc`
- **Download** (T1218.014): Download and save an executable to disk
  `mmc.exe -Embedding {PATH_ABSOLUTE:.msc}`

## Normal locations
- `C:\Windows\System32\mmc.exe`
- `C:\Windows\SysWOW64\mmc.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
