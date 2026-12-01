---
title: "Diantz.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, download, execute]
---
# Diantz.exe

Binary that package existing files into a cabinet (.cab) file

## How attackers use it
- **ADS** (T1564.004): Compress a file (first argument) into a CAB file stored in the Alternate Data Stream (ADS) of the target file.
  `diantz.exe {PATH_ABSOLUTE:.exe} {PATH_ABSOLUTE}:targetFile.cab`
- **Download** (T1105): Download and compress a remote file and store it in a CAB file on local machine.
  `diantz.exe {PATH_SMB:.exe} {PATH_ABSOLUTE:.cab}`
- **Execute** (T1036): Execute diantz directives as defined in the specified Diamond Definition File (.ddf); see resources for the format specification.
  `diantz /f {PATH:.ddf}`

## Normal locations
- `c:\windows\system32\diantz.exe`
- `c:\windows\syswow64\diantz.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
