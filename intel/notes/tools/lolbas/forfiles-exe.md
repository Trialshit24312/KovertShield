---
title: "Forfiles.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, execute]
---
# Forfiles.exe

Selects and executes a command on a file or set of files. This command is useful for batch processing.

## How attackers use it
- **Execute** (T1202): Executes specified command since there is a match for notepad.exe in the c:\windows\System32 folder.
  `forfiles /p c:\windows\system32 /m notepad.exe /c "{CMD}"`
- **ADS** (T1564.004): Executes the evil.exe Alternate Data Stream (AD) since there is a match for notepad.exe in the c:\windows\system32 folder.
  `forfiles /p c:\windows\system32 /m notepad.exe /c "{PATH_ABSOLUTE}:evil.exe"`

## Normal locations
- `C:\Windows\System32\forfiles.exe`
- `C:\Windows\SysWOW64\forfiles.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
