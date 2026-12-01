---
title: "Runonce.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Runonce.exe

Executes a Run Once Task that has been configured in the registry

## How attackers use it
- **Execute** (T1218): Executes a Run Once Task that has been configured in the registry.
  `Runonce.exe /AlternateShellStartup`

## Normal locations
- `C:\Windows\System32\runonce.exe`
- `C:\Windows\SysWOW64\runonce.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
