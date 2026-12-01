---
title: "Mshtml.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Mshtml.dll

Microsoft HTML Viewer

## How attackers use it
- **Execute** (T1218.011): Invoke an HTML Application via mshta.exe (note: pops a security warning and a print dialogue box).
  `rundll32.exe Mshtml.dll,PrintHTML {PATH_ABSOLUTE:.hta}`

## Normal locations
- `c:\windows\system32\mshtml.dll`
- `c:\windows\syswow64\mshtml.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
