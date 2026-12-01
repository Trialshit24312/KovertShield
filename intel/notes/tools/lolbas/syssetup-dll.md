---
title: "Syssetup.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Syssetup.dll

Windows NT System Setup

## How attackers use it
- **AWL Bypass** (T1218.011): Execute the specified (local or remote) .wsh/.sct script with scrobj.dll in the .inf file by calling an information file directive (section name specified).
  `rundll32 syssetup.dll,SetupInfObjectInstallAction DefaultInstall 128 {PATH_ABSOLUTE:.inf}`
- **Execute** (T1218.011): Launch an executable file via the SetupInfObjectInstallAction function and .inf file section directive.
  `rundll32 syssetup.dll,SetupInfObjectInstallAction DefaultInstall 128 {PATH_ABSOLUTE:.inf}`

## Normal locations
- `c:\windows\system32\syssetup.dll`
- `c:\windows\syswow64\syssetup.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
