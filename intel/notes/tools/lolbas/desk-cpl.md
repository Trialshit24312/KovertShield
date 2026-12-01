---
title: "Desk.cpl (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Desk.cpl

Desktop Settings Control Panel

## How attackers use it
- **Execute** (T1218.011): Launch an executable with a .scr extension by calling the InstallScreenSaver function.
  `rundll32.exe desk.cpl,InstallScreenSaver {PATH_ABSOLUTE:.scr}`
- **Execute** (T1218.011): Launch a remote executable with a .scr extension, located on an SMB share, by calling the InstallScreenSaver function.
  `rundll32.exe desk.cpl,InstallScreenSaver {PATH_SMB:.scr}`

## Normal locations
- `C:\Windows\System32\desk.cpl`
- `C:\Windows\SysWOW64\desk.cpl`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
