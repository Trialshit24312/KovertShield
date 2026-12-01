---
title: "Msconfig.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Msconfig.exe

MSConfig is a troubleshooting tool which is used to temporarily disable or re-enable software, device drivers or Windows services that run during startup process to help the user determine the cause of a problem with Windows

## How attackers use it
- **Execute** (T1218): Executes command embeded in crafted c:\windows\system32\mscfgtlc.xml.
  `Msconfig.exe -5`

## Normal locations
- `C:\Windows\System32\msconfig.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
