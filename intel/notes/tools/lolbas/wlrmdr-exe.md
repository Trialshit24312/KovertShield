---
title: "Wlrmdr.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Wlrmdr.exe

Windows Logon Reminder executable

## How attackers use it
- **Execute** (T1202): Execute executable with wlrmdr.exe as parent process
  `wlrmdr.exe -s 3600 -f 0 -t _ -m _ -a 11 -u {PATH:.exe}`

## Normal locations
- `c:\windows\system32\wlrmdr.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
