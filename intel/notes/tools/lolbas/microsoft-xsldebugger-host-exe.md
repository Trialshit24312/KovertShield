---
title: "Microsoft.XslDebugger.Host.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Microsoft.XslDebugger.Host.exe

XSLT Execution Utility included with Visual Studio for debugging XSLT transformations

## How attackers use it
- **Execute** (T1220): Execute C#/JScript/VBScript code through XML/XSL Transformation.
  `Microsoft.XslDebugger.Host.exe {PATH_ABSOLUTE:.xml} {PATH_ABSOLUTE:.xsl} /enable:all`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\Xml\Microsoft.XslDebugger.Host.exe`
- `C:\Program Files (x86)\Microsoft Visual Studio\2022\Community\Common7\IDE\Xml\Microsoft.XslDebugger.Host.exe`
- `C:\Program Files\Microsoft Visual Studio\2022\Professional\Common7\IDE\Xml\Microsoft.XslDebugger.Host.exe`
- `C:\Program Files\Microsoft Visual Studio\2022\Enterprise\Common7\IDE\Xml\Microsoft.XslDebugger.Host.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
