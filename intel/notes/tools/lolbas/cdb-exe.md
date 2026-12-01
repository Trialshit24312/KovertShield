---
title: "Cdb.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Cdb.exe

Debugging tool included with Windows Debugging Tools.

## How attackers use it
- **Execute** (T1127): Launch 64-bit shellcode from the specified .wds file using cdb.exe.
  `cdb.exe -cf {PATH:.wds} -o notepad.exe`
- **Execute** (T1127): Attaching to any process and executing shell commands.
  `cdb.exe -pd -pn {process_name}
.shell {CMD}`
- **Execute** (T1127): Execute arbitrary commands and binaries using a debugging script (see Resources section for a sample file).
  `cdb.exe -c {PATH:.txt} "{CMD}"`

## Normal locations
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe`
- `C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
