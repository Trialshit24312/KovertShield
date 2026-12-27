---
title: "Signtool.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Signtool.exe

Microsoft-signed Authenticode signing and verification tool. Included in the Windows SDK.

## How attackers use it
- **Execute** (T1127): Loads an arbitrary DLL into the Microsoft-signed `signtool` process via `/dlib`. The `/dmdf` file and the target argument are arbitrary.
  `signtool sign /fd SHA256 /dlib "{PATH:.dll}" /dmdf "{PATH}" "{PATH}"`

## Normal locations
- `C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\signtool.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
