---
title: "Jsc.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, compile]
---
# Jsc.exe

Binary file used by .NET to compile JavaScript code to .exe or .dll format

## How attackers use it
- **Compile** (T1127): Use jsc.exe to compile JavaScript code stored in the provided .JS file and generate a .EXE file with the same name.
  `jsc.exe {PATH:.js}`
- **Compile** (T1127): Use jsc.exe to compile JavaScript code stored in the .JS file and generate a DLL file with the same name.
  `jsc.exe /t:library {PATH:.js}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\Jsc.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Jsc.exe`
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\Jsc.exe`
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\Jsc.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
