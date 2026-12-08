---
title: PowerShell 53504 — Windows PowerShell has started an IPC listening thread on
  process
type: windows-event
tags:
- windows-event
- powershell
aliases:
- '53504'
- PowerShell 53504
- event 53504
- event id 53504
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# PowerShell 53504 — Windows PowerShell has started an IPC listening thread on process

**Log:** `Microsoft-Windows-PowerShell/Operational` · **Provider:** Microsoft-Windows-PowerShell · **Level:** Verbose

Script block logging (4104) and module logging (4103) — where malicious PowerShell shows up de-obfuscated.

**What Windows writes:**

> Windows PowerShell has started an IPC listening thread on process: {param1} in AppDomain: {param2}.

| Field | Meaning |
|---|---|
| `param1` |  |
| `param2` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
