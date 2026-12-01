---
title: "Query.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Query.exe

Remote Desktop Services MultiUser Query Utility

## How attackers use it
- **Execute** (T1218): Once executed, `query.exe` will execute `quser.exe` in the same folder. Thus, if `query.exe` is copied to a folder and an arbitrary executable is renamed to `quser.exe`, `query.exe` will spawn it. Instead of `user`, it is also possible to use `session`, `termsession` or `process` as command-line option.
  `query.exe user`

## Normal locations
- `c:\windows\system32\query.exe`
- `c:\windows\syswow64\query.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
