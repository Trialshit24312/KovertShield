---
title: "Shdocvw.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Shdocvw.dll

Shell Doc Object and Control Library.

## How attackers use it
- **Execute** (T1218.011): Launch an executable payload via proxy through a URL (information) file by calling OpenURL.
  `rundll32.exe shdocvw.dll,OpenURL {PATH_ABSOLUTE:.url}`

## Normal locations
- `c:\windows\system32\shdocvw.dll`
- `c:\windows\syswow64\shdocvw.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
