---
title: "AddinUtil.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# AddinUtil.exe

.NET Tool used for updating cache files for Microsoft Office Add-Ins.

## How attackers use it
- **Execute** (T1218): AddinUtil is executed from the directory where the 'Addins.Store' payload exists, AddinUtil will execute the 'Addins.Store' payload.
  `C:\Windows\Microsoft.NET\Framework\v4.0.30319\AddinUtil.exe -AddinRoot:.`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\AddinUtil.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\AddinUtil.exe`
- `C:\Windows\Microsoft.NET\Framework\v3.5\AddInUtil.exe`
- `C:\Windows\Microsoft.NET\Framework64\v3.5\AddInUtil.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
