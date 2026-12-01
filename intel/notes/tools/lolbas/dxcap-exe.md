---
title: "Dxcap.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Dxcap.exe

DirectX diagnostics/debugger included with Visual Studio.

## How attackers use it
- **Execute** (T1127): Launch specified executable as a subprocess of dxcap.exe. Note that you should have write permissions in the current working directory for the command to succeed; alternatively, add '-file c:\path\to\writable\location.ext' as first argument.
  `Dxcap.exe -c {PATH_ABSOLUTE:.exe}`
- **Execute** (T1127): Once executed, `dxcap.exe` will execute `xperf.exe` in the same folder. Thus, if `dxcap.exe` is copied to a folder and an arbitrary executable is renamed to `xperf.exe`, `dxcap.exe` will spawn it.
  `dxcap.exe -usage`

## Normal locations
- `C:\Windows\System32\dxcap.exe`
- `C:\Windows\SysWOW64\dxcap.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
