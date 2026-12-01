---
title: "Cmdkey.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, credentials]
---
# Cmdkey.exe

creates, lists, and deletes stored user names and passwords or credentials.

## How attackers use it
- **Credentials** (T1078): List cached credentials
  `cmdkey /list`

## Normal locations
- `C:\Windows\System32\cmdkey.exe`
- `C:\Windows\SysWOW64\cmdkey.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
