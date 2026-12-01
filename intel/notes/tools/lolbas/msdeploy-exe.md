---
title: "Msdeploy.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, copy, execute]
---
# Msdeploy.exe

Microsoft tool used to deploy Web Applications.

## How attackers use it
- **Execute** (T1218): Launch .bat file via msdeploy.exe.
  `msdeploy.exe -verb:sync -source:RunCommand -dest:runCommand="{PATH_ABSOLUTE:.bat}"`
- **AWL Bypass** (T1218): Launch .bat file via msdeploy.exe.
  `msdeploy.exe -verb:sync -source:RunCommand -dest:runCommand="{PATH_ABSOLUTE:.bat}"`
- **Copy** (T1105): Copy file from source to destination.
  `msdeploy.exe -verb:sync -source:filePath={PATH_ABSOLUTE:.source.ext} -dest:filePath={PATH_ABSOLUTE:.dest.ext}`

## Normal locations
- `C:\Program Files\IIS\Microsoft Web Deploy V2\msdeploy.exe`
- `C:\Program Files (x86)\IIS\Microsoft Web Deploy V2\msdeploy.exe`
- `C:\Program Files\IIS\Microsoft Web Deploy V3\msdeploy.exe`
- `C:\Program Files (x86)\IIS\Microsoft Web Deploy V3\msdeploy.exe`
- `C:\Program Files\IIS\Microsoft Web Deploy V4\msdeploy.exe`
- `C:\Program Files (x86)\IIS\Microsoft Web Deploy V4\msdeploy.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
