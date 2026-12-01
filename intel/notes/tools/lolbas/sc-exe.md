---
title: "Sc.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, ads]
---
# Sc.exe

Used by Windows to manage services

## How attackers use it
- **ADS** (T1564.004): Creates a new service and executes the file stored in the ADS.
  `sc create evilservice binPath="\"c:\\ADS\\file.txt:cmd.exe\" /c echo works > \"c:\ADS\works.txt\"" DisplayName= "evilservice" start= auto\ & sc start evilservice`
- **ADS** (T1564.004): Modifies an existing service and executes the file stored in the ADS.
  `sc config {ExistingServiceName} binPath="\"c:\\ADS\\file.txt:cmd.exe\" /c echo works > \"c:\ADS\works.txt\"" & sc start {ExistingServiceName}`

## Normal locations
- `C:\Windows\System32\sc.exe`
- `C:\Windows\SysWOW64\sc.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
