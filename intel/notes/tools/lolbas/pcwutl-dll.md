---
title: "Pcwutl.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Pcwutl.dll

Microsoft HTML Viewer

## How attackers use it
- **Execute** (T1218.011): Launch executable by calling the LaunchApplication function.
  `rundll32.exe pcwutl.dll,LaunchApplication {PATH:.exe}`

## Normal locations
- `c:\windows\system32\pcwutl.dll`
- `c:\windows\syswow64\pcwutl.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
