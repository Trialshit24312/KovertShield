---
title: Security 4946 — A change has been made to Windows Firewall exception list.
  A rule was added.
type: windows-event
tags:
- windows-event
- security
aliases:
- '4946'
- Security 4946
- event 4946
- event id 4946
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4946 — A change has been made to Windows Firewall exception list. A rule was added.

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates when new rule was locally added to Windows Firewall.

**What Windows writes:**

> A change was made to the Windows Firewall exception list. A rule was added.
>  
> Profile Changed: {ProfileChanged}
> Added Rule:
>  Rule ID: {RuleId}
>  Rule Name: {RuleName}

| Field | Meaning |
|---|---|
| `ProfileChanged` | the list of profiles to which new rule was applied. |
| `RuleId` | the unique new firewall rule identifier. |
| `RuleName` | the name of the rule which was added. |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
