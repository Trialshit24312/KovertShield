---
title: "Reset.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Reset.exe

Remote Desktop Services Reset Utility

## How attackers use it
- **Execute** (T1218): Once executed, `reset.exe` will execute `rwinsta.exe` in the same folder. Thus, if `reset.exe` is copied to a folder and an arbitrary executable is renamed to `rwinsta.exe`, `reset.exe` will spawn it.
  `reset.exe session`

## Normal locations
- `c:\windows\system32\reset.exe`
- `c:\windows\syswow64\reset.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
