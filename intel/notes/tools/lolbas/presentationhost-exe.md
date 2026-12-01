---
title: "Presentationhost.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, execute]
---
# Presentationhost.exe

File is used for executing Browser applications

## How attackers use it
- **Execute** (T1218): Executes the target XAML Browser Application (XBAP) file
  `Presentationhost.exe {PATH_ABSOLUTE:.xbap}`
- **Download** (T1105): It will download a remote payload and place it in INetCache.
  `Presentationhost.exe {REMOTEURL}`

## Normal locations
- `C:\Windows\System32\Presentationhost.exe`
- `C:\Windows\SysWOW64\Presentationhost.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
