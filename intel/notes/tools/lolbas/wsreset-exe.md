---
title: "Wsreset.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, uac-bypass]
---
# Wsreset.exe

Used to reset Windows Store settings according to its manifest file

## How attackers use it
- **UAC Bypass** (T1548.002): During startup, wsreset.exe checks the registry value HKCU\Software\Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command for the command to run. Binary will be executed as a high-integrity process without a UAC prompt being displayed to the user.
  `wsreset.exe`

## Normal locations
- `C:\Windows\System32\wsreset.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
