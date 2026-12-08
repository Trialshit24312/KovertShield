---
title: PowerShell 4106 — Completed invocation of ScriptBlock ID
type: windows-event
tags:
- windows-event
- powershell
aliases:
- '4106'
- PowerShell 4106
- event 4106
- event id 4106
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# PowerShell 4106 — Completed invocation of ScriptBlock ID

**Log:** `Microsoft-Windows-PowerShell/Operational` · **Provider:** Microsoft-Windows-PowerShell · **Level:** Verbose

Script block logging (4104) and module logging (4103) — where malicious PowerShell shows up de-obfuscated.

**What Windows writes:**

> Completed invocation of ScriptBlock ID: {ScriptBlockId}
> Runspace ID: {RunspaceId}

| Field | Meaning |
|---|---|
| `ScriptBlockId` | Joins multi-part script blocks |
| `RunspaceId` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
