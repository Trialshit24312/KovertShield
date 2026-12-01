---
title: "Ilasm.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, compile]
---
# Ilasm.exe

used for compile c# code into dll or exe.

## How attackers use it
- **Compile** (T1127): Binary file used by .NET to compile C#/intermediate (IL) code to .exe
  `ilasm.exe {PATH_ABSOLUTE:.txt} /exe`
- **Compile** (T1127): Binary file used by .NET to compile C#/intermediate (IL) code to dll
  `ilasm.exe {PATH_ABSOLUTE:.txt} /dll`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\ilasm.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ilasm.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
