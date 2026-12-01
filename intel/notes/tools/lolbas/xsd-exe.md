---
title: "xsd.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# xsd.exe

XML Schema Definition Tool included with the Windows Software Development Kit (SDK).

## How attackers use it
- **Download** (T1105): Downloads payload from remote server
  `xsd.exe {REMOTEURL}`

## Normal locations
- `C:\Program Files (x86)\Microsoft SDKs\Windows\<version>\bin\NETFX <version> Tools\xsd.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
