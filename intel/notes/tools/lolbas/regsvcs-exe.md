---
title: "Regsvcs.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Regsvcs.exe

Regsvcs and Regasm are Windows command-line utilities that are used to register .NET Component Object Model (COM) assemblies

## How attackers use it
- **Execute** (T1218.009): Loads the target .NET DLL file and executes the RegisterClass function.
  `regsvcs.exe {PATH:.dll}`
- **AWL Bypass** (T1218.009): Loads the target .NET DLL file and executes the RegisterClass function.
  `regsvcs.exe {PATH:.dll}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\RegSvcs.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\RegSvcs.exe`
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\RegSvcs.exe`
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\RegSvcs.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
