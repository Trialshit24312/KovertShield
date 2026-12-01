---
title: "Gpscript.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Gpscript.exe

Used by group policy to process scripts

## How attackers use it
- **Execute** (T1218): Executes logon scripts configured in Group Policy.
  `Gpscript /logon`
- **Execute** (T1218): Executes startup scripts configured in Group Policy
  `Gpscript /startup`

## Normal locations
- `C:\Windows\System32\gpscript.exe`
- `C:\Windows\SysWOW64\gpscript.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
