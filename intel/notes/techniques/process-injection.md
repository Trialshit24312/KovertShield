---
title: Process injection
type: technique
tags: [evasion, privilege]
---
# Process injection

Writing code into another running process (`VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`, APC queueing,
or "process hollowing" with `NtUnmapViewOfSection`) so malware runs inside a trusted process. Debuggers, game overlays
and anti-cheats use some of the same APIs, so Kovert Shield only weighs this heavily when combined with other signals.

**MITRE ATT&CK:** [[T1055]]
