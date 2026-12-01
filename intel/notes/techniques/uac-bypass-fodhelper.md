---
title: UAC bypass (fodhelper / eventvwr)
type: technique
tags: [privilege-escalation]
---
# UAC bypass via per-user class hijacks

Some auto-elevating Windows tools look up `HKCU\Software\Classes\ms-settings\shell\open\command` (fodhelper,
computerdefaults) or `mscfile` (eventvwr). Malware writes its own command there and launches the tool → its command runs
as admin without a UAC prompt. Kovert Shield flags those keys as Critical and can remove them (backed up first).

**MITRE ATT&CK:** [[T1548.002]]
