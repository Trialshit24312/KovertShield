---
title: "OpenConsole.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# OpenConsole.exe

Console Window host for Windows Terminal

## How attackers use it
- **Execute** (T1202): Execute specified process with OpenConsole.exe as parent process
  `OpenConsole.exe {PATH:.exe}`

## Normal locations
- `C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\Common7\IDE\CommonExtensions\Microsoft\Terminal\ServiceHub\os64\OpenConsole.exe`
- `C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\Common7\IDE\CommonExtensions\Microsoft\Terminal\ServiceHub\os86\OpenConsole.exe`
- `C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\Terminal\ServiceHub\os64\OpenConsole.exe`
- `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.18.10301.0_x64__8wekyb3d8bbwe\OpenConsole.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
