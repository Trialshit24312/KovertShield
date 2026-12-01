---
title: "Sigverif.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Sigverif.exe

File Signature Verification utility to verify digital signatures of files

## How attackers use it
- **Execute** (T1218): Launch sigverif.exe GUI, click 'Advanced', specify arbitrary executable path as 'log file name', then click 'View Log' to execute the binary.
  `sigverif.exe`

## Normal locations
- `C:\Windows\System32\sigverif.exe`
- `C:\Windows\SysWOW64\sigverif.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
