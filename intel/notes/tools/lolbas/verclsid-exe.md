---
title: "Verclsid.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Verclsid.exe

Used to verify a COM object before it is instantiated by Windows Explorer

## How attackers use it
- **Execute** (T1218.012): Used to verify a COM object before it is instantiated by Windows Explorer
  `verclsid.exe /S /C {CLSID}`

## Normal locations
- `C:\Windows\System32\verclsid.exe`
- `C:\Windows\SysWOW64\verclsid.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
