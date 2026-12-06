---
title: "TextTransformCore.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# TextTransformCore.exe

.NET Core T4 Text Template transformation tool included with Visual Studio. Processes T4 template files (.tt) that can contain arbitrary C# code which executes during template processing. Part of the "Text Template Transformation" component (`Microsoft.VisualStudio.Component.TextTemplating`) in Visual Studio. Requires .NET Core Runtime to be pre-installed.

## How attackers use it
- **Execute** (T1127): Executes code contained in a T4 template file (.tt) as VB.net or C# (with full .NET Framework access).
  `TextTransformCore.exe {PATH:.tt}`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\TextTransformCore.exe`
- `C:\Program Files\Microsoft Visual Studio\2022\Professional\Common7\IDE\TextTransformCore.exe`
- `C:\Program Files\Microsoft Visual Studio\2022\Enterprise\Common7\IDE\TextTransformCore.exe`
- `C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\TextTransformCore.exe`
- `C:\Program Files\Microsoft Visual Studio\18\Professional\Common7\IDE\TextTransformCore.exe`
- `C:\Program Files\Microsoft Visual Studio\18\Enterprise\Common7\IDE\TextTransformCore.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
