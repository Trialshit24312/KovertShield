---
title: "vstest.console.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass]
---
# vstest.console.exe

VSTest.Console.exe is the command-line tool to run tests

## How attackers use it
- **AWL Bypass** (T1127): VSTest functionality may allow an adversary to executes their malware by wrapping it as a test method then build it to a .exe or .dll file to be later run by vstest.console.exe. This may both allow AWL bypass or defense bypass in general
  `vstest.console.exe {PATH:.dll}`

## Normal locations
- `C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\TestWindow\vstest.console.exe`
- `C:\Program Files (x86)\Microsoft Visual Studio\2022\TestAgent\Common7\IDE\CommonExtensions\Microsoft\TestWindow\vstest.console.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
