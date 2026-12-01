---
title: "cmdl32.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# cmdl32.exe

Microsoft Connection Manager Auto-Download

## How attackers use it
- **Download** (T1105): Download a file from the web address specified in the configuration file. The downloaded file will be in %TMP% under the name VPNXXXX.tmp where "X" denotes a random number or letter.
  `cmdl32 /vpn /lan %cd%\config`

## Normal locations
- `C:\Windows\System32\cmdl32.exe`
- `C:\Windows\SysWOW64\cmdl32.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
