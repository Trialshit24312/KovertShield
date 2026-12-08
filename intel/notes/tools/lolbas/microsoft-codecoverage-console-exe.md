---
title: "Microsoft.CodeCoverage.Console.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Microsoft.CodeCoverage.Console.exe

Command-line code-coverage tool shipped with Visual Studio.

## How attackers use it
- **Execute** (T1127): Executes an arbitrary command as a child of the signed code-coverage host via `CodeCoverage.exe`, breaking the parent-process lineage that would normally point at the real launcher.
  `Microsoft.CodeCoverage.Console.exe collect {CMD}`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\Extensions\Microsoft\CodeCoverage.Console\Microsoft.CodeCoverage.Console.exe`
- `C:\Program Files\Microsoft Visual Studio\2022\Enterprise\Common7\IDE\Extensions\Microsoft\CodeCoverage.Console\Microsoft.CodeCoverage.Console.exe`
- `C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\Extensions\Microsoft\CodeCoverage.Console\Microsoft.CodeCoverage.Console.exe`
- `C:\Program Files\Microsoft Visual Studio\2022\Professional\Common7\IDE\Extensions\Microsoft\CodeCoverage.Console\Microsoft.CodeCoverage.Console.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
