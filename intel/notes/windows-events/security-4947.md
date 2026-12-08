---
title: Security 4947 — A change has been made to Windows Firewall exception list.
  A rule was modified.
type: windows-event
tags:
- windows-event
- security
aliases:
- '4947'
- Security 4947
- event 4947
- event id 4947
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4947 — A change has been made to Windows Firewall exception list. A rule was modified.

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates when Windows Firewall rule was modified.

**What Windows writes:**

> A change was made to the Windows Firewall exception list. A rule was modified.
>  
> Profile Changed: {ProfileChanged}
> Modified Rule:
>  Rule ID: {RuleId}
>  Rule Name: {RuleName}

| Field | Meaning |
|---|---|
| `ProfileChanged` | the list of profiles to which changed rule is applied. |
| `RuleId` | the unique identifier for modified firewall rule. |
| `RuleName` | the name of the rule which was modified. |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
