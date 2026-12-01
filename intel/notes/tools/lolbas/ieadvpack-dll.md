---
title: "Ieadvpack.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Ieadvpack.dll

INF installer for Internet Explorer. Has much of the same functionality as advpack.dll.

## How attackers use it
- **AWL Bypass** (T1218.011): Execute the specified (local or remote) .wsh/.sct script with scrobj.dll in the .inf file by calling an information file directive (section name specified).
  `rundll32.exe ieadvpack.dll,LaunchINFSection {PATH_ABSOLUTE:.inf},DefaultInstall_SingleUser,1,`
- **AWL Bypass** (T1218.011): Execute the specified (local or remote) .wsh/.sct script with scrobj.dll in the .inf file by calling an information file directive (DefaultInstall section implied).
  `rundll32.exe ieadvpack.dll,LaunchINFSection {PATH_ABSOLUTE:.inf},,1,`
- **Execute** (T1218.011): Launch a DLL payload by calling the RegisterOCX function.
  `rundll32.exe ieadvpack.dll,RegisterOCX {PATH:.dll}`
- **Execute** (T1218.011): Launch an executable by calling the RegisterOCX function.
  `rundll32.exe ieadvpack.dll,RegisterOCX {PATH:.exe}`
- **Execute** (T1218.011): Launch command line by calling the RegisterOCX function.
  `rundll32 ieadvpack.dll, RegisterOCX {CMD}`

## Normal locations
- `c:\windows\system32\ieadvpack.dll`
- `c:\windows\syswow64\ieadvpack.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
