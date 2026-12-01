---
title: "ECMangen.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# ECMangen.exe

Command-line tool for managing certificates in Microsoft Exchange Server.

## How attackers use it
- **Download** (T1105): Downloads payload from remote server
  `ECMangen.exe {REMOTEURL}`

## Normal locations
- `C:\Program Files (x86)\Microsoft SDKs\Windows\<version>\Bin\ECMangen.exe`
- `C:\Program Files (x86)\Microsoft SDKs\Windows\<version>\Bin\x64\ECMangen.exe`
- `C:\Program Files\Microsoft\Exchange Server\<version>\Bin\ECMangen.exe`
- `C:\Program Files\Microsoft\Exchange Server\Bin\ECMangen.exe`
- `C:\Program Files\Microsoft\Exchange Server\ClientAccess\Bin\ECMangen.exe`
- `C:\ExchangeServer\Bin\ECMangen.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
