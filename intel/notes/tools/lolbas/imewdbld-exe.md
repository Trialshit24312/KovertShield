---
title: "IMEWDBLD.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# IMEWDBLD.exe

Microsoft IME Open Extended Dictionary Module

## How attackers use it
- **Download** (T1105): IMEWDBLD.exe attempts to load a dictionary file, if provided a URL as an argument, it will download the file served at by that URL and save it to INetCache.
  `C:\Windows\System32\IME\SHARED\IMEWDBLD.exe {REMOTEURL}`

## Normal locations
- `C:\Windows\System32\IME\SHARED\IMEWDBLD.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
