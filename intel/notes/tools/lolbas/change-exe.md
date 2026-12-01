---
title: "Change.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Change.exe

Remote Desktop Services MultiUser Change Utility

## How attackers use it
- **Execute** (T1218): Once executed, `change.exe` will execute `chgusr.exe` in the same folder. Thus, if `change.exe` is copied to a folder and an arbitrary executable is renamed to `chgusr.exe`, `change.exe` will spawn it. Instead of `user`, it is also possible to use `port` or `logon` as command-line option.
  `change.exe user`

## Normal locations
- `c:\windows\system32\change.exe`
- `c:\windows\syswow64\change.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
