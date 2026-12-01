---
title: "Csc.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, compile]
---
# Csc.exe

Binary file used by .NET Framework to compile C# code

## How attackers use it
- **Compile** (T1127): Use csc.exe to compile C# code, targeting the .NET Framework, stored in the specified .cs file and output the compiled version to the specified .exe path.
  `csc.exe -out:{PATH:.exe} {PATH:.cs}`
- **Compile** (T1127): Use csc.exe to compile C# code, targeting the .NET Framework, stored in the specified .cs file and output the compiled version to a DLL file with the same name.
  `csc -target:library {PATH:.cs}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\Csc.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Csc.exe`
- `C:\Windows\Microsoft.NET\Framework\v3.5\csc.exe`
- `C:\Windows\Microsoft.NET\Framework64\v3.5\csc.exe`
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\csc.exe`
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\csc.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
