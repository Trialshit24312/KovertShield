---
title: "dtutil.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, copy]
---
# dtutil.exe

Microsoft command line utility used to manage SQL Server Integration Services packages.

## How attackers use it
- **Copy** (T1105): Copy file from source to destination
  `dtutil.exe /FILE {PATH_ABSOLUTE:.source.ext} /COPY FILE;{PATH_ABSOLUTE:.dest.ext}`

## Normal locations
- `C:\Program Files\Microsoft SQL Server\<version>\DTS\Binn\dtutil.exe`
- `C:\Program Files (x86)\Microsoft SQL Server\<version>\DTS\Binn\dtutil.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
