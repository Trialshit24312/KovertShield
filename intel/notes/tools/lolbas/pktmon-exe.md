---
title: "Pktmon.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, reconnaissance]
---
# Pktmon.exe

Capture Network Packets on the windows 10 with October 2018 Update or later.

## How attackers use it
- **Reconnaissance** (T1040): Will start a packet capture and store log file as PktMon.etl. Use pktmon.exe stop
  `pktmon.exe start --etw`
- **Reconnaissance** (T1040): Select Desired ports for packet capture
  `pktmon.exe filter add -p 445`

## Normal locations
- `c:\windows\system32\pktmon.exe`
- `c:\windows\syswow64\pktmon.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
