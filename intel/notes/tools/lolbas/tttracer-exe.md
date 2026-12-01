---
title: "Tttracer.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, dump, execute]
---
# Tttracer.exe

Used by Windows 1809 and newer to Debug Time Travel

## How attackers use it
- **Execute** (T1127): Execute specified executable from tttracer.exe. Requires administrator privileges.
  `tttracer.exe {PATH_ABSOLUTE:.exe}`
- **Dump** (T1003): Dumps process using tttracer.exe. Requires administrator privileges
  `TTTracer.exe -dumpFull -attach {PID}`

## Normal locations
- `C:\Windows\System32\tttracer.exe`
- `C:\Windows\SysWOW64\tttracer.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
