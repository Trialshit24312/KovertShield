---
title: "Tracker.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Tracker.exe

Tool included with Microsoft .Net Framework.

## How attackers use it
- **Execute** (T1127): Use tracker.exe to proxy execution of an arbitrary DLL into another process. Since tracker.exe is also signed it can be used to bypass application whitelisting solutions.
  `Tracker.exe /d {PATH:.dll} /c C:\Windows\write.exe`
- **AWL Bypass** (T1127): Use tracker.exe to proxy execution of an arbitrary DLL into another process. Since tracker.exe is also signed it can be used to bypass application whitelisting solutions.
  `Tracker.exe /d {PATH:.dll} /c C:\Windows\write.exe`

## Normal locations
- `no default`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
