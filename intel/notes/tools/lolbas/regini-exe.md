---
title: "Regini.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads]
---
# Regini.exe

Used to manipulate the registry

## How attackers use it
- **ADS** (T1564.004): Write registry keys from data inside the Alternate data stream.
  `regini.exe {PATH}:hidden.ini`

## Normal locations
- `C:\Windows\System32\regini.exe`
- `C:\Windows\SysWOW64\regini.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
