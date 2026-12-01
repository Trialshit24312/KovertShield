---
title: "FsiAnyCpu.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass]
---
# FsiAnyCpu.exe

32/64-bit FSharp (F#) Interpreter included with Visual Studio.

## How attackers use it
- **AWL Bypass** (T1059): Execute F# code via script file
  `fsianycpu.exe {PATH:.fsscript}`
- **AWL Bypass** (T1059): Execute F# code via interactive command line
  `fsianycpu.exe`

## Normal locations
- `c:\Program Files (x86)\Microsoft Visual Studio\2019\Professional\Common7\IDE\CommonExtensions\Microsoft\FSharp\fsianycpu.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
