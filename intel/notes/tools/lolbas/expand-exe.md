---
title: "Expand.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, copy, download]
---
# Expand.exe

Binary that expands one or more compressed files

## How attackers use it
- **Download** (T1105): Copies source file to destination.
  `expand {PATH_SMB:.bat} {PATH_ABSOLUTE:.bat}`
- **Copy** (T1105): Copies source file to destination.
  `expand {PATH_ABSOLUTE:.source.ext} {PATH_ABSOLUTE:.dest.ext}`
- **ADS** (T1564.004): Copies source file to destination Alternate Data Stream (ADS)
  `expand {PATH_SMB:.bat} {PATH_ABSOLUTE}:file.bat`

## Normal locations
- `C:\Windows\System32\Expand.exe`
- `C:\Windows\SysWOW64\Expand.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
