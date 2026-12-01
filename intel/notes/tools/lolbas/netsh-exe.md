---
title: "Netsh.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Netsh.exe

Netsh is a Windows tool used to manipulate network interface settings.

## How attackers use it
- **Execute** (T1546.007): Use Netsh in order to execute a .dll file and also gain persistence, every time the netsh command is called
  `netsh.exe add helper {PATH_ABSOLUTE:.dll}`

## Normal locations
- `C:\WINDOWS\System32\Netsh.exe`
- `C:\WINDOWS\SysWOW64\Netsh.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
