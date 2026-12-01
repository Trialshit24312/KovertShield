---
title: "vbc.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, compile]
---
# vbc.exe

Binary file used for compile vbs code

## How attackers use it
- **Compile** (T1127): Binary file used by .NET to compile Visual Basic code to an executable.
  `vbc.exe /target:exe {PATH_ABSOLUTE:.vb}`
- **Compile** (T1127): Binary file used by .NET to compile Visual Basic code to an executable.
  `vbc -reference:Microsoft.VisualBasic.dll {PATH_ABSOLUTE:.vb}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\vbc.exe`
- `C:\Windows\Microsoft.NET\Framework\v3.5\vbc.exe`
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\vbc.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe`
- `C:\Windows\Microsoft.NET\Framework64\v3.5\vbc.exe`
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\vbc.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
