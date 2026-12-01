---
title: "Pixtool.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Pixtool.exe

Command line utility for taking and analyzing PIX GPU captures.

## How attackers use it
- **Execute** (T1127): Launches an executable via PIX command-line utility.
  `pixtool.exe launch {PATH_ABSOLUTE:.exe}`

## Normal locations
- `C:\Program Files\Microsoft PIX\pixtool.exe`
- `C:\Program Files (x86)\Microsoft PIX\pixtool.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
