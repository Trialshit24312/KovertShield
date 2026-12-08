---
title: PowerShell 4105 — Started invocation of ScriptBlock ID
type: windows-event
tags:
- windows-event
- powershell
aliases:
- '4105'
- PowerShell 4105
- event 4105
- event id 4105
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# PowerShell 4105 — Started invocation of ScriptBlock ID

**Log:** `Microsoft-Windows-PowerShell/Operational` · **Provider:** Microsoft-Windows-PowerShell · **Level:** Verbose

Script block logging (4104) and module logging (4103) — where malicious PowerShell shows up de-obfuscated.

**What Windows writes:**

> Started invocation of ScriptBlock ID: {ScriptBlockId}
> Runspace ID: {RunspaceId}

| Field | Meaning |
|---|---|
| `ScriptBlockId` | Joins multi-part script blocks |
| `RunspaceId` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
