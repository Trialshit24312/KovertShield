---
title: "wuauclt.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# wuauclt.exe

Windows Update Client

## How attackers use it
- **Execute** (T1218): Loads and executes DLL code on attach.
  `wuauclt.exe /UpdateDeploymentProvider {PATH_ABSOLUTE:.dll} /RunHandlerComServer`

## Normal locations
- `C:\Windows\System32\wuauclt.exe`
- `C:\Windows\UUS\amd64\wuauclt.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
