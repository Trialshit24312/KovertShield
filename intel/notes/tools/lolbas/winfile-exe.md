---
title: "winfile.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# winfile.exe

Windows File Manager executable

## How attackers use it
- **Execute** (T1202): Execute an executable file with WinFile as a parent process.
  `winfile.exe {PATH:.exe}`

## Normal locations
- `C:\Windows\System32\winfile.exe`
- `C:\Windows\winfile.exe`
- `C:\Program Files\WinFile\winfile.exe`
- `C:\Program Files (x86)\WinFile\winfile.exe`
- `C:\Program Files\WindowsApps\Microsoft.WindowsFileManager_10.3.0.0_x64__8wekyb3d8bbwe\WinFile\winfile.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
