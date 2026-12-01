---
title: "Runexehelper.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Runexehelper.exe

Launcher process

## How attackers use it
- **Execute** (T1218): Launches the specified exe. Prerequisites: (1) diagtrack_action_output environment variable must be set to an existing, writable folder; (2) runexewithargs_output.txt file cannot exist in the folder indicated by the variable.
  `runexehelper.exe {PATH_ABSOLUTE:.exe}`

## Normal locations
- `c:\windows\system32\runexehelper.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
