---
title: "Fsi.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass]
---
# Fsi.exe

64-bit FSharp (F#) Interpreter included with Visual Studio and DotNet Core SDK.

## How attackers use it
- **AWL Bypass** (T1059): Execute F# code via script file
  `fsi.exe {PATH:.fsscript}`
- **AWL Bypass** (T1059): Execute F# code via interactive command line
  `fsi.exe`

## Normal locations
- `C:\Program Files\dotnet\sdk\<version>\FSharp\fsi.exe`
- `C:\Program Files (x86)\Microsoft Visual Studio\2019\Professional\Common7\IDE\CommonExtensions\Microsoft\FSharp\fsi.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
