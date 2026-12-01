---
title: "Tar.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, copy]
---
# Tar.exe

Used by Windows to extract and create archives.

## How attackers use it
- **ADS** (T1564.004): Compress one or more files to an alternate data stream (ADS).
  `tar -cf {PATH}:ads {PATH_ABSOLUTE:folder}`
- **ADS** (T1564.004): Decompress a compressed file from an alternate data stream (ADS).
  `tar -xf {PATH}:ads`
- **Copy** (T1105): Extracts archive.tar from the remote (internal) host to the current host.
  `tar -xf {PATH_SMB:.tar}`

## Normal locations
- `C:\Windows\System32\tar.exe`
- `C:\Windows\SysWOW64\tar.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
