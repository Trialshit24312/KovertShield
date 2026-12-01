---
title: "VSIISExeLauncher.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# VSIISExeLauncher.exe

Binary will execute specified binary. Part of VS/VScode installation.

## How attackers use it
- **Execute** (T1218): The above binary will execute other binary.
  `VSIISExeLauncher.exe -p {PATH:.exe} -a "{CMD:args}"`

## Normal locations
- `C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\Common7\IDE\Extensions\Microsoft\Web Tools\ProjectSystem\VSIISExeLauncher.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
