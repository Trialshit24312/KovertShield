---
title: "Ngentask.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Ngentask.exe

Microsoft .NET Framework Native Image Generator task host (Microsoft .NET Framework optimization service)

## How attackers use it
- **Execute** (T1218): The undocumented `/NGen:` argument overrides the default `<framework directory>\ngen.exe` path and launches the supplied executable path as a child process with the fixed arguments `ExecuteQueuedItems 2 /LegacyServiceBehavior` (optionally `/Silent`). `/Critical` is only accepted with `/RuntimeWide`, and `/CriticalTaskTimeLimit:0` makes the task exit shortly after the child completes. The `/NGen:` value is taken literally and should not contain spaces.
  `ngentask.exe /RuntimeWide /Critical /CriticalTaskTimeLimit:0 /NGen:{PATH_ABSOLUTE:.exe}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\ngentask.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ngentask.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
