---
title: "Register-cimprovider.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Register-cimprovider.exe

Used to register new wmi providers

## How attackers use it
- **Execute** (T1218): Load the target .DLL.
  `Register-cimprovider -path {PATH_ABSOLUTE:.dll}`

## Normal locations
- `C:\Windows\System32\Register-cimprovider.exe`
- `C:\Windows\SysWOW64\Register-cimprovider.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
