---
title: "CL_Mutexverifiers.ps1 (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# CL_Mutexverifiers.ps1

Proxy execution with CL_Mutexverifiers.ps1

## How attackers use it
- **Execute** (T1216): Import the PowerShell Diagnostic CL_Mutexverifiers script and call runAfterCancelProcess to launch an executable.
  `. C:\Windows\diagnostics\system\AERO\CL_Mutexverifiers.ps1   \nrunAfterCancelProcess {PATH:.ps1}`

## Normal locations
- `C:\Windows\diagnostics\system\WindowsUpdate\CL_Mutexverifiers.ps1`
- `C:\Windows\diagnostics\system\Audio\CL_Mutexverifiers.ps1`
- `C:\Windows\diagnostics\system\WindowsUpdate\CL_Mutexverifiers.ps1`
- `C:\Windows\diagnostics\system\Video\CL_Mutexverifiers.ps1`
- `C:\Windows\diagnostics\system\Speech\CL_Mutexverifiers.ps1`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
