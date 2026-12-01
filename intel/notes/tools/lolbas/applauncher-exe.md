---
title: "AppLauncher.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# AppLauncher.exe

User Experience Virtualization tool that launches applications under monitoring to capture and synchronize user settings.

## How attackers use it
- **Execute** (T1127): Launches an executable via User Experience Virtualization tool.
  `AppLauncher.exe {PATH_ABSOLUTE:.exe}`

## Normal locations
- `C:\Program Files\Windows Kits\10\Microsoft User Experience Virtualization\Management\AppLauncher.exe`
- `C:\Program Files (x86)\Windows Kits\10\Microsoft User Experience Virtualization\Management\AppLauncher.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
