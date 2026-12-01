---
title: "Setupapi.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Setupapi.dll

Windows Setup Application Programming Interface

## How attackers use it
- **AWL Bypass** (T1218.011): Execute the specified (local or remote) .wsh/.sct script with scrobj.dll in the .inf file by calling an information file directive (section name specified).
  `rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 128 {PATH_ABSOLUTE:.inf}`
- **Execute** (T1218.011): Launch an executable file via the InstallHinfSection function and .inf file section directive.
  `rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 128 {PATH_ABSOLUTE:.inf}`

## Normal locations
- `c:\windows\system32\setupapi.dll`
- `c:\windows\syswow64\setupapi.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
