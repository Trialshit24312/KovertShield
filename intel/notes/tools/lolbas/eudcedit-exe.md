---
title: "Eudcedit.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, uac-bypass]
---
# Eudcedit.exe

Private Character Editor Windows Utility

## How attackers use it
- **UAC Bypass** (T1548.002): Once executed, the Private Charecter Editor will be opened - click OK, then click File -> Font Links. In the next window choose the option "Link with Selected Fonts" and click on Save As, then in the opened enter the command you want to execute.
  `eudcedit`

## Normal locations
- `c:\windows\system32\eudcedit.exe`
- `c:\windows\syswow64\eudcedit.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
