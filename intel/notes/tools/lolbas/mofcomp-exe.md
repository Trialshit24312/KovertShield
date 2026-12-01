---
title: "Mofcomp.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Mofcomp.exe

Compiler that parses a file containing MOF statements and adds the classes and class instances defined in the file to the WMI repository. Threat actors can leverage this binary to install malicious MOF scripts

## How attackers use it
- **Execute** (T1047): Abuse of mofcomp.exe to parse a file which contains MOF statements in order create new classes as part of the WMI repository
  `mofcomp.exe {PATH_ABSOLUTE:.mof}`

## Normal locations
- `C:\Windows\System32\wbem\mofcomp.exe`
- `C:\Windows\SysWOW64\wbem\mofcomp.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
