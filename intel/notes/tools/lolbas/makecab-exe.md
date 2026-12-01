---
title: "Makecab.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, download, execute]
---
# Makecab.exe

Binary to package existing files into a cabinet (.cab) file

## How attackers use it
- **ADS** (T1564.004): Compresses the target file into a CAB file stored in the Alternate Data Stream (ADS) of the target file.
  `makecab {PATH_ABSOLUTE:.exe} {PATH_ABSOLUTE}:autoruns.cab`
- **ADS** (T1564.004): Compresses the target file into a CAB file stored in the Alternate Data Stream (ADS) of the target file.
  `makecab {PATH_SMB:.exe} {PATH_ABSOLUTE}:file.cab`
- **Download** (T1105): Download and compresses the target file and stores it in the target file.
  `makecab {PATH_SMB:.exe} {PATH_ABSOLUTE:.cab}`
- **Execute** (T1036): Execute makecab commands as defined in the specified Diamond Definition File (.ddf); see resources for the format specification.
  `makecab /F {PATH:.ddf}`

## Normal locations
- `C:\Windows\System32\makecab.exe`
- `C:\Windows\SysWOW64\makecab.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
