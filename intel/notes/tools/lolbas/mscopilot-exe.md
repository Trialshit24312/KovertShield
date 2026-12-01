---
title: "Mscopilot.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Mscopilot.exe

Microsoft Copilot app

## How attackers use it
- **Execute** (T1218.015): `mscopilot.exe` will spawn the provided command. Parent `mscopilot.exe` process needs to be killed to avoid command being executed an infinite number of times.
  `mscopilot.exe --no-startup-window --disable-gpu-sandbox --gpu-launcher="{CMD} && taskkill /f /im mscopilot.exe &&"`

## Normal locations
- `C:\Program Files (x86)\Microsoft\Copilot\Application\mscopilot.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
