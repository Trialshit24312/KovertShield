---
title: "ssh-keygen.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# ssh-keygen.exe

Key-generation utility of OpenSSH for Windows.

## How attackers use it
- **Execute** (T1218): Loads the DLL at the given path into the `ssh-keygen` process via the PKCS#11 provider argument. `DllMain` executes immediately on load; `ssh-keygen` then fails to resolve `C_GetFunctionList` and exits with code 255.
  `ssh-keygen -D "{PATH:.dll}"`

## Normal locations
- `C:\Windows\System32\OpenSSH\ssh-keygen.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
