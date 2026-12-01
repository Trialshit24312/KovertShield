---
title: "Odbcconf.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Odbcconf.exe

Used in Windows for managing ODBC connections

## How attackers use it
- **Execute** (T1218.008): Execute DllRegisterServer from DLL specified.
  `odbcconf /a {REGSVR {PATH_ABSOLUTE:.dll}}`
- **Execute** (T1218.008): Install a driver and load the DLL. Requires administrator privileges.
  `odbcconf INSTALLDRIVER "lolbas-project|Driver={PATH_ABSOLUTE:.dll}|APILevel=2"
odbcconf configsysdsn "lolbas-project" "DSN=lolbas-project"`
- **Execute** (T1218.008): Load DLL specified in target .RSP file. See the Code Sample section for an example .RSP file.
  `odbcconf -f {PATH:.rsp}`

## Normal locations
- `C:\Windows\System32\odbcconf.exe`
- `C:\Windows\SysWOW64\odbcconf.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
