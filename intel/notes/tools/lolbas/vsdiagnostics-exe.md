---
title: "VSDiagnostics.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# VSDiagnostics.exe

Command-line tool used for performing diagnostics.

## How attackers use it
- **Execute** (T1127): Starts a collection session with sessionID 1 and calls kernelbase.CreateProcessW to launch specified executable.
  `VSDiagnostics.exe start 1 /launch:{PATH:.exe}`
- **Execute** (T1127): Starts a collection session with sessionID 2 and calls kernelbase.CreateProcessW to launch specified executable. Arguments specified in launchArgs are passed to CreateProcessW.
  `VSDiagnostics.exe start 2 /launch:{PATH:.exe} /launchArgs:"{CMD:args}"`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\2022\Community\Team Tools\DiagnosticsHub\Collector\VSDiagnostics.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
