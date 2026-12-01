---
title: "Microsoft.Workflow.Compiler.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Microsoft.Workflow.Compiler.exe

A utility included with .NET that is capable of compiling and executing C# or VB.net code.

## How attackers use it
- **Execute** (T1127): Compile and execute C# or VB.net code in a XOML file referenced in the first argument (any extension accepted).
  `Microsoft.Workflow.Compiler.exe {PATH} {PATH:.log}`
- **Execute** (T1127): Compile and execute C# or VB.net code in a XOML file referenced in the test.txt file.
  `Microsoft.Workflow.Compiler.exe {PATH} {PATH:.log}`
- **AWL Bypass** (T1127): Compile and execute C# or VB.net code in a XOML file referenced in the test.txt file.
  `Microsoft.Workflow.Compiler.exe {PATH} {PATH:.log}`

## Normal locations
- `C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
