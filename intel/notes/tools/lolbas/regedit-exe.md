---
title: "Regedit.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads]
---
# Regedit.exe

Used by Windows to manipulate registry

## How attackers use it
- **ADS** (T1564.004): Export the target Registry key to the specified .REG file.
  `regedit /E {PATH_ABSOLUTE}:regfile.reg HKEY_CURRENT_USER\MyCustomRegKey`
- **ADS** (T1564.004): Import the target .REG file into the Registry.
  `regedit {PATH_ABSOLUTE}:regfile.reg`

## Normal locations
- `C:\Windows\regedit.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
