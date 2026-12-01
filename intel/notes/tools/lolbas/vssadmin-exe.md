---
title: "Vssadmin.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, tamper]
---
# Vssadmin.exe

Volume Shadow Copy Service administrative command-line tool

## How attackers use it
- **Tamper** (T1490): Delete all volume shadow copies on the host without prompting
  `vssadmin delete shadows /all /quiet`

## Normal locations
- `C:\Windows\System32\vssadmin.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
