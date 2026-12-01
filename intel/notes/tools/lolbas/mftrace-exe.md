---
title: "Mftrace.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Mftrace.exe

Trace log generation tool for Media Foundation Tools.

## How attackers use it
- **Execute** (T1127): Launch specified executable as a subprocess of Mftrace.exe.
  `Mftrace.exe {PATH:.exe}`

## Normal locations
- `C:\Program Files (x86)\Windows Kits\10\bin\10.0.16299.0\x86\mftrace.exe`
- `C:\Program Files (x86)\Windows Kits\10\bin\10.0.16299.0\x64\mftrace.exe`
- `C:\Program Files (x86)\Windows Kits\10\bin\x86\mftrace.exe`
- `C:\Program Files (x86)\Windows Kits\10\bin\x64\mftrace.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
