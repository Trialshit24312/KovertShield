---
title: "Shell32.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Shell32.dll

Windows Shell Common Dll

## How attackers use it
- **Execute** (T1218.011): Launch a DLL payload by calling the Control_RunDLL function.
  `rundll32.exe shell32.dll,Control_RunDLL {PATH_ABSOLUTE:.dll}`
- **Execute** (T1218.011): Launch an executable by calling the ShellExec_RunDLL function.
  `rundll32.exe shell32.dll,ShellExec_RunDLL {PATH:.exe}`
- **Execute** (T1218.011): Launch command line by calling the ShellExec_RunDLL function.
  `rundll32 SHELL32.DLL,ShellExec_RunDLL {PATH:.exe} {CMD:args}`
- **Execute** (T1218.011): Load a DLL/CPL by calling undocumented Control_RunDLLNoFallback function.
  `rundll32.exe shell32.dll,#44 {PATH:.dll}`

## Normal locations
- `c:\windows\system32\shell32.dll`
- `c:\windows\syswow64\shell32.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
