---
title: "IntelliTrace.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# IntelliTrace.exe

Visual Studio command-line tool for collecting and managing diagnostic trace files.

## How attackers use it
- **Execute** (T1127): Launches an executable via Visual Studio command line utility.
  `IntelliTrace.exe launch /cp:"collectionplan.xml" /f:"c:\users\public\log" "C:\Windows\System32\calc.exe"`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\IntelliTrace\IntelliTrace.exe`
- `C:\Program Files (x86)\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\IntelliTrace\IntelliTrace.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
