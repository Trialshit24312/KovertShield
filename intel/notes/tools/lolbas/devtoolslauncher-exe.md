---
title: "Devtoolslauncher.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Devtoolslauncher.exe

Binary will execute specified binary. Part of VS/VScode installation.

## How attackers use it
- **Execute** (T1127): The above binary will execute other binary.
  `devtoolslauncher.exe LaunchForDeploy {PATH_ABSOLUTE:.exe} "{CMD:args}" test`
- **Execute** (T1127): The above binary will execute other binary.
  `devtoolslauncher.exe LaunchForDebug {PATH_ABSOLUTE:.exe} "{CMD:args}" test`

## Normal locations
- `c:\windows\system32\devtoolslauncher.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
