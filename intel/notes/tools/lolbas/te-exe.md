---
title: "te.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# te.exe

Testing tool included with Microsoft Test Authoring and Execution Framework (TAEF).

## How attackers use it
- **Execute** (T1127): Run COM Scriptlets (e.g. VBScript) by calling a Windows Script Component (WSC) file.
  `te.exe {PATH:.wsc}`
- **Execute** (T1127): Execute commands from a DLL file with Test Authoring and Execution Framework (TAEF) tests. See resources section for required structures.
  `te.exe {PATH:.dll}`

## Normal locations
- `no default`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
