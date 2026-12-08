---
title: PowerShell 4103 — Event 4103
type: windows-event
tags:
- windows-event
- powershell
aliases:
- '4103'
- PowerShell 4103
- event 4103
- event id 4103
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# PowerShell 4103 — Event 4103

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

**Turn it on:** Needs *PowerShell Module Logging* (Group Policy).

**Rules that use it:** 34 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
