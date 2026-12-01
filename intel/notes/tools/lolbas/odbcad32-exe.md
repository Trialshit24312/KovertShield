---
title: "odbcad32.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, uac-bypass]
---
# odbcad32.exe

ODBC Data Source Administrator to manage User/System DSNs and ODBC drivers.

## How attackers use it
- **UAC Bypass** (T1548.002): Launch odbcad32.exe GUI, click 'Tracing' tab, click 'Browsing' button, enter abitrary command in the File Dialog's path, press enter.
  `odbcad32.exe`

## Normal locations
- `c:\windows\system32\odbcad32.exe`
- `c:\windows\syswow64\odbcad32.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
