---
title: Security 4647 — User initiated logoff
type: windows-event
tags:
- windows-event
- security
aliases:
- '4647'
- Security 4647
- event 4647
- event id 4647
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4647 — User initiated logoff

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event is generated when a logoff is initiated. No further user-initiated activity can occur. This event can be interpreted as a logoff event.

**What Windows writes:**

> User initiated logoff:
> Subject:
>  Security ID: {TargetUserSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
>  Logon ID: {TargetLogonId}
> This event is generated when a logoff is initiated. No further user-initiated activity can occur. This event can be interpreted as a logoff event.

| Field | Meaning |
|---|---|
| `TargetUserSid` | SID of account that requested the "logoff" operation |
| `TargetUserName` | the name of the account that requested the "logoff" operation |
| `TargetDomainName` | subject's domain or computer name. |
| `TargetLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |

**Rules that use it:** 1 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
