---
title: "Ieframe.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Ieframe.dll

Internet Browser DLL for translating HTML code.

## How attackers use it
- **Execute** (T1218.011): Launch an executable payload via proxy through a(n) URL (information) file by calling OpenURL.
  `rundll32.exe ieframe.dll,OpenURL {PATH_ABSOLUTE:.url}`

## Normal locations
- `c:\windows\system32\ieframe.dll`
- `c:\windows\syswow64\ieframe.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
