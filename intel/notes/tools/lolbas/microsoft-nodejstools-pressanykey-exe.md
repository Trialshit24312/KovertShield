---
title: "Microsoft.NodejsTools.PressAnyKey.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Microsoft.NodejsTools.PressAnyKey.exe

Part of the NodeJS Visual Studio tools.

## How attackers use it
- **Execute** (T1127): Launch specified executable as a subprocess of Microsoft.NodejsTools.PressAnyKey.exe.
  `Microsoft.NodejsTools.PressAnyKey.exe normal 1 {PATH:.exe}`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\<version>\Community\Common7\IDE\Extensions\Microsoft\NodeJsTools\NodeJsTools\Microsoft.NodejsTools.PressAnyKey.exe`
- `C:\Program Files (x86)\Microsoft Visual Studio\<version>\Community\Common7\IDE\Extensions\Microsoft\NodeJsTools\NodeJsTools\Microsoft.NodejsTools.PressAnyKey.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
