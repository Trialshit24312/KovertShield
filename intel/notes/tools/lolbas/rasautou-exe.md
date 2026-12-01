---
title: "Rasautou.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Rasautou.exe

Windows Remote Access Dialer

## How attackers use it
- **Execute** (T1218): Loads the target .DLL specified in -d and executes the export specified in -p. Options removed in Windows 10.
  `rasautou -d {PATH:.dll} -p export_name -a a -e e`

## Normal locations
- `C:\Windows\System32\rasautou.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
