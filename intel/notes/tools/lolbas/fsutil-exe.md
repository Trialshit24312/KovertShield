---
title: "Fsutil.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute, tamper]
---
# Fsutil.exe

File System Utility

## How attackers use it
- **Tamper** (T1485): Zero out a file
  `fsutil.exe file setZeroData offset=0 length=9999999999 {PATH_ABSOLUTE}`
- **Tamper** (T1485): Delete the USN journal volume to hide file creation activity
  `fsutil.exe usn deletejournal /d c:`
- **Execute** (T1218): Executes a pre-planted binary named netsh.exe from the current directory.
  `fsutil.exe trace decode`
- **Tamper** (T1562.001): Instantly creates a new file of any specified size to exhaust free disk space.
  `fsutil.exe file createnew {PATH_ABSOLUTE} {LENGTH_IN_BYTES}`

## Normal locations
- `C:\Windows\System32\fsutil.exe`
- `C:\Windows\SysWOW64\fsutil.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
