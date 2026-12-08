---
title: Security 4948 — A change has been made to Windows Firewall exception list.
  A rule was deleted.
type: windows-event
tags:
- windows-event
- security
aliases:
- '4948'
- Security 4948
- event 4948
- event id 4948
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4948 — A change has been made to Windows Firewall exception list. A rule was deleted.

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates when Windows Firewall rule was deleted.

**What Windows writes:**

> A change was made to the Windows Firewall exception list. A rule was deleted.
>  
> Profile Changed: {ProfileChanged}
> Deleted Rule:
>  Rule ID: {RuleId}
>  Rule Name: {RuleName}

| Field | Meaning |
|---|---|
| `ProfileChanged` | the list of profiles to which deleted rule was applied. |
| `RuleId` | the unique identifier for deleted firewall rule. |
| `RuleName` | the name of the rule which was deleted. |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
