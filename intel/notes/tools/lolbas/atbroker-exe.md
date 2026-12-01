---
title: "Atbroker.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Atbroker.exe

Helper binary for Assistive Technology (AT)

## How attackers use it
- **Execute** (T1218): Start a registered Assistive Technology (AT).
  `ATBroker.exe /start malware`

## Normal locations
- `C:\Windows\System32\Atbroker.exe`
- `C:\Windows\SysWOW64\Atbroker.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
