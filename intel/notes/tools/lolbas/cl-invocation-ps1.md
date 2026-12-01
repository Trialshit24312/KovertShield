---
title: "CL_Invocation.ps1 (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# CL_Invocation.ps1

Aero diagnostics script

## How attackers use it
- **Execute** (T1216): Import the PowerShell Diagnostic CL_Invocation script and call SyncInvoke to launch an executable.
  `. C:\Windows\diagnostics\system\AERO\CL_Invocation.ps1   \nSyncInvoke {CMD}`

## Normal locations
- `C:\Windows\diagnostics\system\AERO\CL_Invocation.ps1`
- `C:\Windows\diagnostics\system\Audio\CL_Invocation.ps1`
- `C:\Windows\diagnostics\system\WindowsUpdate\CL_Invocation.ps1`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
