---
title: "dotnet-counters.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# dotnet-counters.exe

.NET diagnostic tool for monitoring performance counters of .NET applications in real-time. Installed via 'dotnet tool install --global dotnet-counters' (.NET SDK required).

## How attackers use it
- **Execute** (T1127): Launches the specified executable as a child process while collecting performance counter data for 1 second.
  `dotnet-counters.exe collect --duration 1 -- {PATH:.exe}`

## Normal locations
- `C:\Users\<user>\.dotnet\tools\dotnet-counters.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
