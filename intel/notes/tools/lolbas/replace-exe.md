---
title: "Replace.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, copy, download]
---
# Replace.exe

Used to replace file with another file

## How attackers use it
- **Copy** (T1105): Copy .cab file to destination
  `replace.exe {PATH_ABSOLUTE:.cab} {PATH_ABSOLUTE:folder} /A`
- **Download** (T1105): Download/Copy executable to specified folder
  `replace.exe {PATH_SMB:.exe} {PATH_ABSOLUTE:folder} /A`

## Normal locations
- `C:\Windows\System32\replace.exe`
- `C:\Windows\SysWOW64\replace.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
