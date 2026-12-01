---
title: "Setres.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Setres.exe

Configures display settings

## How attackers use it
- **Execute** (T1218): Sets the resolution and then launches 'choice' command from the working directory.
  `setres.exe -w 800 -h 600`

## Normal locations
- `c:\windows\system32\setres.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
