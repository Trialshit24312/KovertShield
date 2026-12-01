---
title: "dsdbutil.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, dump]
---
# dsdbutil.exe

Dsdbutil is a command-line tool that is built into Windows Server. It is available if you have the AD LDS server role installed. Can be used as a command line utility to export Active Directory.

## How attackers use it
- **Dump** (T1003.003): dsdbutil supports VSS snapshot creation
  `dsdbutil.exe "activate instance ntds" "snapshot" "create" "quit" "quit"`
- **Dump** (T1003.003): Mounting the snapshot with its GUID
  `dsdbutil.exe "activate instance ntds" "snapshot" "mount {GUID}" "quit" "quit"`
- **Dump** (T1003.003): Deletes the mount of the snapshot
  `dsdbutil.exe "activate instance ntds" "snapshot" "delete {GUID}" "quit" "quit"`
- **Dump** (T1003.003): Mounting with snapshot identifier
  `dsdbutil.exe "activate instance ntds" "snapshot" "create" "list all" "mount 1" "quit" "quit"`
- **Dump** (T1003.003): Deletes the mount of the snapshot
  `dsdbutil.exe "activate instance ntds" "snapshot" "list all" "delete 1" "quit" "quit"`

## Normal locations
- `C:\Windows\System32\dsdbutil.exe`
- `C:\Windows\SysWOW64\dsdbutil.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
