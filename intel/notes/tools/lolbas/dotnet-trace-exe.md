---
title: "dotnet-trace.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# dotnet-trace.exe

.NET diagnostic tool for collecting runtime traces from .NET applications. Installed via 'dotnet tool install --global dotnet-trace' (.NET SDK required).

## How attackers use it
- **Execute** (T1127): Launches the specified executable as a child process while collecting runtime trace data for 1 second during execution.
  `dotnet-trace.exe collect --duration 00:00:01 -- {PATH:.exe}`

## Normal locations
- `C:\Users\<user>\.dotnet\tools\dotnet-trace.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
