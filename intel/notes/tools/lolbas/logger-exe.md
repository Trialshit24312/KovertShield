---
title: "Logger.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Logger.exe

A logging configuration tool from the Windows Kits used to start and manage process logging.

## How attackers use it
- **Execute** (T1202): Executes the command specified after the `RUN` parameter as a child of `logger.exe`.
  `logger.exe RUN "{CMD}"`
- **Execute** (T1202): Executes the command specified after the `RUNW` parameter as a child of `logger.exe`.
  `logger.exe RUNW "{CMD}"`
- **Execute** (T1202): Executes the command specified as a child of `logger.exe`.
  `logger.exe "{CMD}"`

## Normal locations
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\logger.exe`
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\logger.exe`
- `C:\Program Files\Windows Kits\10\Debuggers\x86\logger.exe`
- `C:\Program Files\Windows Kits\10\Debuggers\x64\logger.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
