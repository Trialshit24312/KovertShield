---
title: "setupugc.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# setupugc.exe

Setup Unattend Generic Command Processor used during Windows deployment.

## How attackers use it
- **Execute** (T1218): By first setting a command to a specific registry under `Setup-Unattend-Settings`, e.g. via: `reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\UnattendSettings\Setup-Unattend-Settings\RunSynchronous\1" /v Path /d "{CMD}" /f`, executing the following will cause it to execute the command.
  `setupugc.exe specialize`
- **Execute** (T1218): Same technique as above, but using the `auditUser` command-line option.
  `setupugc.exe auditUser`

## Normal locations
- `C:\Windows\System32\setupugc.exe`
- `C:\Windows\SysWOW64\setupugc.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
