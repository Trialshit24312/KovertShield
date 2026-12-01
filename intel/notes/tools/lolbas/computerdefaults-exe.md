---
title: "ComputerDefaults.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, uac-bypass]
---
# ComputerDefaults.exe

ComputerDefaults.exe is a Windows system utility for managing default applications for tasks like web browsing, emailing, and media playback.

## How attackers use it
- **UAC Bypass** (T1548.002): Upon execution, ComputerDefaults.exe checks two registry values at HKEY_CURRENT_USER\Software\Classes\ms-settings\Shell\open\command; if these are set by an attacker, the set command will be executed as a high-integrity process without a UAC prompt being displayed to the user. See 'resources' for which registry keys/values to set.
  `ComputerDefaults.exe`

## Normal locations
- `C:\Windows\System32\ComputerDefaults.exe`
- `C:\Windows\SysWOW64\ComputerDefaults.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
