---
title: "Pnputil.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Pnputil.exe

Used for installing drivers

## How attackers use it
- **Execute** (T1547): Used for installing drivers
  `pnputil.exe -i -a {PATH_ABSOLUTE:.inf}`

## Normal locations
- `C:\Windows\system32\pnputil.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
