---
title: "AppCert.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# AppCert.exe

Windows App Certification Kit command-line tool.

## How attackers use it
- **Execute** (T1127): Execute an executable file via the Windows App Certification Kit command-line tool.
  `appcert.exe test -apptype desktop -setuppath {PATH_ABSOLUTE:.exe} -reportoutputpath {PATH_ABSOLUTE:.xml}`
- **Execute** (T1218.007): Install an MSI file via an msiexec instance spawned via appcert.exe as parent process.
  `appcert.exe test -apptype desktop -setuppath {PATH_ABSOLUTE:.msi} -setupcommandline /q -reportoutputpath {PATH_ABSOLUTE:.xml}`

## Normal locations
- `C:\Program Files (x86)\Windows Kits\10\App Certification Kit\appcert.exe`
- `C:\Program Files\Windows Kits\10\App Certification Kit\appcert.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
