---
title: "Comsvcs.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, dump]
---
# Comsvcs.dll

COM+ Services

## How attackers use it
- **Dump** (T1003.001): Calls the MiniDump exported function of comsvcs.dll, which in turns calls MiniDumpWriteDump.
  `rundll32 C:\windows\system32\comsvcs.dll MiniDump {LSASS_PID} dump.bin full`

## Normal locations
- `c:\windows\system32\comsvcs.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
