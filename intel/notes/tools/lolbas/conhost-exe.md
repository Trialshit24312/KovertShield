---
title: "Conhost.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Conhost.exe

Console Window host

## How attackers use it
- **Execute** (T1202): Execute a command line with conhost.exe as parent process
  `conhost.exe {CMD}`
- **Execute** (T1202): Execute a command line with conhost.exe as parent process
  `conhost.exe --headless {CMD}`

## Normal locations
- `c:\windows\system32\conhost.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
