---
title: "Schtasks.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Schtasks.exe

Schedule periodic tasks

## How attackers use it
- **Execute** (T1053.005): Create a recurring task to execute every minute.
  `schtasks /create /sc minute /mo 1 /tn "Reverse shell" /tr "{CMD}"`
- **Execute** (T1053.005): Create a scheduled task on a remote computer for persistence/lateral movement
  `schtasks /create /s targetmachine /tn "MyTask" /tr "{CMD}" /sc daily`

## Normal locations
- `c:\windows\system32\schtasks.exe`
- `c:\windows\syswow64\schtasks.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
