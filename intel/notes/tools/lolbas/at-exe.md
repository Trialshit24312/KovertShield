---
title: "At.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# At.exe

Schedule periodic tasks

## How attackers use it
- **Execute** (T1053.002): Create a recurring task to execute every day at a specific time.
  `C:\Windows\System32\at.exe 09:00 /interactive /every:m,t,w,th,f,s,su {CMD}`

## Normal locations
- `C:\WINDOWS\System32\At.exe`
- `C:\WINDOWS\SysWOW64\At.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
