---
title: "Url.dll (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, execute]
---
# Url.dll

Internet Shortcut Shell Extension DLL.

## How attackers use it
- **Execute** (T1218.011): Launch a HTML application payload by calling OpenURL.
  `rundll32.exe url.dll,OpenURL {PATH_ABSOLUTE:.hta}`
- **Execute** (T1218.011): Launch an executable payload via proxy through a .url (information) file by calling OpenURL.
  `rundll32.exe url.dll,OpenURL {PATH_ABSOLUTE:.url}`
- **Execute** (T1218.011): Launch an executable by calling OpenURL.
  `rundll32.exe url.dll,OpenURL file://^C^:^/^W^i^n^d^o^w^s^/^s^y^s^t^e^m^3^2^/^c^a^l^c^.^e^x^e`
- **Execute** (T1218.011): Launch an executable by calling FileProtocolHandler.
  `rundll32.exe url.dll,FileProtocolHandler {PATH_ABSOLUTE:.exe}`
- **Execute** (T1218.011): Launch an executable by calling FileProtocolHandler.
  `rundll32.exe url.dll,FileProtocolHandler file://^C^:^/^W^i^n^d^o^w^s^/^s^y^s^t^e^m^3^2^/^c^a^l^c^.^e^x^e`
- **Execute** (T1218.011): Launch a HTML application payload by calling FileProtocolHandler.
  `rundll32.exe url.dll,FileProtocolHandler file:///C:/test/test.hta`

## Normal locations
- `c:\windows\system32\url.dll`
- `c:\windows\syswow64\url.dll`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
