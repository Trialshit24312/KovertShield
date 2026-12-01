---
title: "Control.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, execute]
---
# Control.exe

Binary used to launch controlpanel items in Windows

## How attackers use it
- **ADS** (T1218.002): Execute evil.dll which is stored in an Alternate Data Stream (ADS).
  `control.exe {PATH_ABSOLUTE}:evil.dll`
- **Execute** (T1218.002): Execute .cpl file. A CPL is a DLL file with CPlApplet export function)
  `control.exe {PATH_ABSOLUTE:.cpl}`

## Normal locations
- `C:\Windows\System32\control.exe`
- `C:\Windows\SysWOW64\control.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
