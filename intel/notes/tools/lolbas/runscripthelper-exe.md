---
title: "Runscripthelper.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Runscripthelper.exe

Execute target PowerShell script

## How attackers use it
- **Execute** (T1218): Execute the PowerShell script with .txt extension
  `runscripthelper.exe surfacecheck \\?\{PATH_ABSOLUTE:.txt} {PATH_ABSOLUTE:folder}`

## Normal locations
- `C:\Windows\WinSxS\amd64_microsoft-windows-u..ed-telemetry-client_31bf3856ad364e35_10.0.16299.15_none_c2df1bba78111118\Runscripthelper.exe`
- `C:\Windows\WinSxS\amd64_microsoft-windows-u..ed-telemetry-client_31bf3856ad364e35_10.0.16299.192_none_ad4699b571e00c4a\Runscripthelper.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
