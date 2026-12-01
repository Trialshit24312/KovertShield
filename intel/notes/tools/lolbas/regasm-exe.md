---
title: "Regasm.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Regasm.exe

Part of .NET

## How attackers use it
- **AWL Bypass** (T1218.009): Loads the target .NET DLL file and executes the RegisterClass function.
  `regasm.exe {PATH:.dll}`
- **Execute** (T1218.009): Loads the target .DLL file and executes the UnRegisterClass function.
  `regasm.exe /U {PATH:.dll}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\regasm.exe`
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\regasm.exe`
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\regasm.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\regasm.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
