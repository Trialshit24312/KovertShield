---
title: "csi.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# csi.exe

Command line interface included with Visual Studio.

## How attackers use it
- **Execute** (T1127): Use csi.exe to run unsigned C# code.
  `csi.exe {PATH:.cs}`

## Normal locations
- `c:\Program Files (x86)\Microsoft Visual Studio\2017\Community\MSBuild\15.0\Bin\Roslyn\csi.exe`
- `c:\Program Files (x86)\Microsoft Web Tools\Packages\Microsoft.Net.Compilers.X.Y.Z\tools\csi.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
