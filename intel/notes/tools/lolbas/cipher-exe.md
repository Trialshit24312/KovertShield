---
title: "Cipher.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, tamper]
---
# Cipher.exe

File Encryption Utility

## How attackers use it
- **Tamper** (T1485): Zero out a file
  `cipher /w:{PATH_ABSOLUTE:folder}`
- **Tamper** (T1562): Encrypt a file
  `cipher.exe /e {PATH_ABSOLUTE}`

## Normal locations
- `c:\windows\system32\cipher.exe`
- `c:\windows\syswow64\cipher.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
