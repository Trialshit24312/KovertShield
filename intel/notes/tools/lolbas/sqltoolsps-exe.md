---
title: "SQLToolsPS.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# SQLToolsPS.exe

Tool included with Microsoft SQL that loads SQL Server cmdlts. A replacement for sqlps.exe. Successor to sqlps.exe in SQL Server 2016+.

## How attackers use it
- **Execute** (T1218): Run a SQL Server PowerShell mini-console without Module and ScriptBlock Logging.
  `SQLToolsPS.exe -noprofile -command Start-Process {PATH:.exe}`

## Normal locations
- `C:\Program files (x86)\Microsoft SQL Server\130\Tools\Binn\sqlps.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
