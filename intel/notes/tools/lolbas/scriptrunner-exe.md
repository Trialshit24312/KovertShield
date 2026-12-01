---
title: "Scriptrunner.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Scriptrunner.exe

Execute binary through proxy binary to evade defensive counter measures

## How attackers use it
- **Execute** (T1202): Executes executable
  `Scriptrunner.exe -appvscript {PATH:.exe}`
- **Execute** (T1218): Executes cmd file from remote server
  `ScriptRunner.exe -appvscript {PATH_SMB:.cmd}`

## Normal locations
- `C:\Windows\System32\scriptrunner.exe`
- `C:\Windows\SysWOW64\scriptrunner.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
