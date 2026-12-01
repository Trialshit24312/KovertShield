---
title: "Wfc.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass]
---
# Wfc.exe

The Workflow Command-line Compiler tool is included with the Windows Software Development Kit (SDK).

## How attackers use it
- **AWL Bypass** (T1127): Execute arbitrary C# code embedded in a XOML file.
  `wfc.exe {PATH_ABSOLUTE:.xoml}`

## Normal locations
- `C:\Program Files (x86)\Microsoft SDKs\Windows\v10.0A\bin\NETFX 4.8 Tools\wfc.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
