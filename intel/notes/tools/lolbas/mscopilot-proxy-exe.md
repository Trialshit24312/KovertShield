---
title: "Mscopilot_proxy.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Mscopilot_proxy.exe

Microsoft Copilot proxy launcher

## How attackers use it
- **Execute** (T1218.015): `mscopilot_proxy.exe` will spawn the provided command. Parent `mscopilot_proxy.exe` process needs to be killed to avoid command being executed an infinite number of times.
  `mscopilot_proxy.exe --no-startup-window --disable-gpu-sandbox --gpu-launcher="cmd.exe /c calc.exe && taskkill /f /im mscopilot.exe &&"`

## Normal locations
- `C:\Program Files (x86)\Microsoft\Copilot\Application\mscopilot_proxy.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
