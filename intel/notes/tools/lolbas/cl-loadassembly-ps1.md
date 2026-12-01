---
title: "CL_LoadAssembly.ps1 (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# CL_LoadAssembly.ps1

PowerShell Diagnostic Script

## How attackers use it
- **Execute** (T1216): Proxy execute Managed DLL with PowerShell
  `powershell.exe -ep bypass -command "set-location -path C:\Windows\diagnostics\system\Audio; import-module .\CL_LoadAssembly.ps1; LoadAssemblyFromPath ..\..\..\..\testing\fun.dll;[Program]::Fun()"`

## Normal locations
- `C:\Windows\diagnostics\system\Audio\CL_LoadAssembly.ps1`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
