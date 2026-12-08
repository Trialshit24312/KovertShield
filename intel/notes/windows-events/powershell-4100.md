---
title: PowerShell 4100 — Event 4100
type: windows-event
tags:
- windows-event
- powershell
aliases:
- '4100'
- PowerShell 4100
- event 4100
- event id 4100
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# PowerShell 4100 — Event 4100

**Log:** `Microsoft-Windows-PowerShell/Operational` · **Provider:** Microsoft-Windows-PowerShell · **Level:** Information

Script block logging (4104) and module logging (4103) — where malicious PowerShell shows up de-obfuscated.

**What Windows writes:**

> {Payload}
> Context:
> {ContextInfo}
> User Data:
> {UserData}

| Field | Meaning |
|---|---|
| `ContextInfo` | Host, engine and user context |
| `UserData` |  |
| `Payload` | Pipeline/module execution details |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
