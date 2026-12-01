---
title: "Cscript.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads]
---
# Cscript.exe

Binary used to execute scripts in Windows

## How attackers use it
- **ADS** (T1564.004): Use cscript.exe to exectute a Visual Basic script stored in an Alternate Data Stream (ADS).
  `cscript //e:vbscript {PATH_ABSOLUTE}:script.vbs`

## Normal locations
- `C:\Windows\System32\cscript.exe`
- `C:\Windows\SysWOW64\cscript.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
