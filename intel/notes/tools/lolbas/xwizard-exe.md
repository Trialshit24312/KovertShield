---
title: "Xwizard.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, execute]
---
# Xwizard.exe

Execute custom class that has been added to the registry or download a file with Xwizard.exe

## How attackers use it
- **Execute** (T1218): Xwizard.exe running a custom class that has been added to the registry.
  `xwizard RunWizard {00000001-0000-0000-0000-0000FEEDACDC}`
- **Execute** (T1218): Xwizard.exe running a custom class that has been added to the registry. The /t and /u switch prevent an error message in later Windows 10 builds.
  `xwizard RunWizard /taero /u {00000001-0000-0000-0000-0000FEEDACDC}`
- **Download** (T1105): Xwizard.exe uses RemoteApp and Desktop Connections wizard to download a file, and save it to INetCache.
  `xwizard RunWizard {7940acf8-60ba-4213-a7c3-f3b400ee266d} /z{REMOTEURL}`

## Normal locations
- `C:\Windows\System32\xwizard.exe`
- `C:\Windows\SysWOW64\xwizard.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
