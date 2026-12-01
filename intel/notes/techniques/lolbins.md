---
title: Living-off-the-land binaries
type: technique
tags: [execution, evasion]
aliases: [LOLBins]
---
# Living-off-the-land binaries

Malware abuses trusted Windows programs so the process looks legitimate:
- `mshta.exe` running a remote `.hta` or inline `javascript:`/`vbscript:`
- `rundll32.exe` loading a DLL from Temp/AppData, or inline JavaScript
- `regsvr32.exe /i:http...` (remote scriptlet)
- `certutil.exe -urlcache` and `bitsadmin /transfer` used as downloaders
- `wscript`/`cscript` running `.js`/`.vbs` from Downloads or Temp

The program is signed by Microsoft — what matters is **what it's told to run**. Kovert Shield inspects command lines and
scores the payload file instead. See [[encoded-powershell]], [[dll-sideloading]].

**MITRE ATT&CK:** [[T1218]]
