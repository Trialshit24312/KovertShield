---
title: "dnx.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# dnx.exe

.NET Execution environment file included with .NET.

## How attackers use it
- **Execute** (T1127): Execute C# code located in the specified folder via 'Program.cs' and 'Project.json' (Note - Requires dependencies)
  `dnx.exe {PATH_ABSOLUTE:folder}`

## Normal locations
- `no default`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
