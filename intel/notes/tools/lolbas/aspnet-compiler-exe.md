---
title: "Aspnet_Compiler.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass]
---
# Aspnet_Compiler.exe

ASP.NET Compilation Tool

## How attackers use it
- **AWL Bypass** (T1127): Execute C# code with the Build Provider and proper folder structure in place.
  `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\aspnet_compiler.exe -v none -p C:\users\cpl.internal\desktop\asptest\ -f C:\users\cpl.internal\desktop\asptest\none -u`

## Normal locations
- `c:\Windows\Microsoft.NET\Framework\v4.0.30319\aspnet_compiler.exe`
- `c:\Windows\Microsoft.NET\Framework64\v4.0.30319\aspnet_compiler.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
