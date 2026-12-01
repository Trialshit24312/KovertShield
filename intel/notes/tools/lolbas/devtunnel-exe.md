---
title: "devtunnel.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# devtunnel.exe

Binary to enable forwarded ports on windows operating systems.

## How attackers use it
- **Download** (T1105): Enabling a forwarded port for locally hosted service at port 8080 to be exposed on the internet.
  `devtunnel.exe host -p 8080`

## Normal locations
- `C:\Users\<username>\AppData\Local\Temp\.net\devtunnel\devtunnel.exe`
- `C:\Users\<username>\AppData\Local\Temp\DevTunnels\devtunnel.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
