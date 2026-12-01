---
title: "Extexport.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Extexport.exe

Load a DLL located in the c:\test folder with a specific name.

## How attackers use it
- **Execute** (T1218): Load a DLL located in the specified folder with one of the following names mozcrt19.dll, mozsqlite3.dll, or sqlite.dll.
  `Extexport.exe {PATH_ABSOLUTE:folder} foo bar`

## Normal locations
- `C:\Program Files\Internet Explorer\Extexport.exe`
- `C:\Program Files (x86)\Internet Explorer\Extexport.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
