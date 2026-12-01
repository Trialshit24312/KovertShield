---
title: "AccCheckConsole.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# AccCheckConsole.exe

Verifies UI accessibility requirements

## How attackers use it
- **Execute** (T1218): Load a managed DLL in the context of AccCheckConsole.exe. The -window switch value can be set to an arbitrary active window name.
  `AccCheckConsole.exe -window "Untitled - Notepad" {PATH_ABSOLUTE:.dll}`
- **AWL Bypass** (T1218): Load a managed DLL in the context of AccCheckConsole.exe. The -window switch value can be set to an arbitrary active window name.
  `AccCheckConsole.exe -window "Untitled - Notepad" {PATH_ABSOLUTE:.dll}`

## Normal locations
- `C:\Program Files (x86)\Windows Kits\10\bin\10.0.22000.0\x86\AccChecker\AccCheckConsole.exe`
- `C:\Program Files (x86)\Windows Kits\10\bin\10.0.22000.0\x64\AccChecker\AccCheckConsole.exe`
- `C:\Program Files (x86)\Windows Kits\10\bin\10.0.22000.0\arm\AccChecker\AccCheckConsole.exe`
- `C:\Program Files (x86)\Windows Kits\10\bin\10.0.22000.0\arm64\AccChecker\AccCheckConsole.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
