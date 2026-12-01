---
title: "Winword.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# Winword.exe

Microsoft Office binary

## How attackers use it
- **Download** (T1105): Downloads payload from remote server
  `winword.exe {REMOTEURL}`

## Normal locations
- `C:\Program Files\Microsoft Office\root\Office16\winword.exe`
- `C:\Program Files (x86)\Microsoft Office 16\ClientX86\Root\Office16\winword.exe`
- `C:\Program Files\Microsoft Office 16\ClientX64\Root\Office16\winword.exe`
- `C:\Program Files (x86)\Microsoft Office\Office16\winword.exe`
- `C:\Program Files\Microsoft Office\Office16\winword.exe`
- `C:\Program Files (x86)\Microsoft Office 15\ClientX86\Root\Office15\winword.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
