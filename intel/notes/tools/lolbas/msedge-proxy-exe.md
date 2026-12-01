---
title: "msedge_proxy.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, execute]
---
# msedge_proxy.exe

Microsoft Edge Browser

## How attackers use it
- **Download** (T1105): msedge_proxy will download malicious file.
  `C:\Program Files (x86)\Microsoft\Edge\Application\msedge_proxy.exe {REMOTEURL:.zip}`
- **Execute** (T1218.015): msedge_proxy.exe will execute file in the background
  `C:\Program Files (x86)\Microsoft\Edge\Application\msedge_proxy.exe --disable-gpu-sandbox --gpu-launcher="{CMD} &&"`

## Normal locations
- `C:\Program Files (x86)\Microsoft\Edge\Application\msedge_proxy.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
