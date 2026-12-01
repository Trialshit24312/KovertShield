---
title: "Zipfldr.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Zipfldr.dll

Compressed Folder library

## How attackers use it
- **Execute** (T1218.011): Launch an executable payload by calling RouteTheCall.
  `rundll32.exe zipfldr.dll,RouteTheCall {PATH:.exe}`
- **Execute** (T1218.011): Launch an executable payload by calling RouteTheCall (obfuscated).
  `rundll32.exe zipfldr.dll,RouteTheCall file://^C^:^/^W^i^n^d^o^w^s^/^s^y^s^t^e^m^3^2^/^c^a^l^c^.^e^x^e`

## Normal locations
- `c:\windows\system32\zipfldr.dll`
- `c:\windows\syswow64\zipfldr.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
