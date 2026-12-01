---
title: "CustomShellHost.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# CustomShellHost.exe

A host process that is used by custom shells when using Windows in Kiosk mode.

## How attackers use it
- **Execute** (T1218): Executes explorer.exe (with command-line argument /NoShellRegistrationCheck) if present in the current working folder.
  `CustomShellHost.exe`

## Normal locations
- `C:\Windows\System32\CustomShellHost.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
