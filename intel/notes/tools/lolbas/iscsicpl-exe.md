---
title: "iscsicpl.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, uac-bypass]
---
# iscsicpl.exe

Microsoft iSCSI Initiator Control Panel tool

## How attackers use it
- **UAC Bypass** (T1548.002): c:\windows\syswow64\iscsicpl.exe has a DLL injection through `C:\Users\<username>\AppData\Local\Microsoft\WindowsApps\ISCSIEXE.dll`, resulting in UAC bypass.
  `c:\windows\syswow64\iscsicpl.exe`
- **UAC Bypass** (T1548.002): Both `c:\windows\system32\iscsicpl.exe` and `c:\windows\system64\iscsicpl.exe` have UAC bypass through launching iscicpl.exe, then navigating into the Configuration tab, clicking Report, then launching your custom command.
  `iscsicpl.exe`

## Normal locations
- `c:\windows\system32\iscsicpl.exe`
- `c:\windows\syswow64\iscsicpl.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
