---
title: "Psr.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, reconnaissance]
---
# Psr.exe

Windows Problem Steps Recorder, used to record screen and clicks.

## How attackers use it
- **Reconnaissance** (T1113): Record a user screen without creating a GUI. You should use "psr.exe /stop" to stop recording and create output file.
  `psr.exe /start /output {PATH_ABSOLUTE:.zip} /sc 1 /gui 0`

## Normal locations
- `c:\windows\system32\psr.exe`
- `c:\windows\syswow64\psr.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
