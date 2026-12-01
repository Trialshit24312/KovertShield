---
title: "Advpack.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Advpack.dll

Utility for installing software and drivers with rundll32.exe

## How attackers use it
- **AWL Bypass** (T1218.011): Execute the specified (local or remote) .wsh/.sct script with scrobj.dll in the .inf file by calling an information file directive (section name specified).
  `rundll32.exe advpack.dll,LaunchINFSection {PATH:.inf},DefaultInstall_SingleUser,1,`
- **AWL Bypass** (T1218.011): Execute the specified (local or remote) .wsh/.sct script with scrobj.dll in the .inf file by calling an information file directive (DefaultInstall section implied).
  `rundll32.exe advpack.dll,LaunchINFSection {PATH:.inf},,1,`
- **Execute** (T1218.011): Launch a DLL payload by calling the RegisterOCX function.
  `rundll32.exe advpack.dll,RegisterOCX {PATH:.dll}`
- **Execute** (T1218.011): Launch an executable by calling the RegisterOCX function.
  `rundll32.exe advpack.dll,RegisterOCX {PATH:.exe}`
- **Execute** (T1218.011): Launch command line by calling the RegisterOCX function.
  `rundll32 advpack.dll, RegisterOCX {CMD}`

## Normal locations
- `c:\windows\system32\advpack.dll`
- `c:\windows\syswow64\advpack.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
