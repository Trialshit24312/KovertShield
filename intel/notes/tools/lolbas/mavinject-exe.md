---
title: "Mavinject.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, execute]
---
# Mavinject.exe

Used by App-v in Windows

## How attackers use it
- **Execute** (T1218.013): Inject evil.dll into a process with PID 3110.
  `MavInject.exe 3110 /INJECTRUNNING {PATH_ABSOLUTE:.dll}`
- **ADS** (T1564.004): Inject file.dll stored as an Alternate Data Stream (ADS) into a process with PID 4172
  `Mavinject.exe 4172 /INJECTRUNNING {PATH_ABSOLUTE}:file.dll`

## Normal locations
- `C:\Windows\System32\mavinject.exe`
- `C:\Windows\SysWOW64\mavinject.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
