---
title: "Teams.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Teams.exe

Electron runtime binary which runs the Teams application

## How attackers use it
- **Execute** (T1218.015): Generate JavaScript payload and package.json, and save to "%LOCALAPPDATA%\\Microsoft\\Teams\\current\\app\\" before executing.
  `teams.exe`
- **Execute** (T1218.015): Generate JavaScript payload and package.json, archive in ASAR file and save to "%LOCALAPPDATA%\\Microsoft\\Teams\\current\\app.asar" before executing.
  `teams.exe`
- **Execute** (T1218.015): Teams spawns cmd.exe as a child process of teams.exe and executes the ping command
  `teams.exe --disable-gpu-sandbox --gpu-launcher="{CMD} &&"`

## Normal locations
- `C:\Users\<username>\AppData\Local\Microsoft\Teams\current\Teams.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
