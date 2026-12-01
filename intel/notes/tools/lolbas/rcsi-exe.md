---
title: "rcsi.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# rcsi.exe

Non-Interactive command line inerface included with Visual Studio.

## How attackers use it
- **Execute** (T1127): Use embedded C# within the csx script to execute the code.
  `rcsi.exe {PATH:.csx}`
- **AWL Bypass** (T1127): Use embedded C# within the csx script to execute the code.
  `rcsi.exe {PATH:.csx}`

## Normal locations
- `no default`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
