---
title: Security 4722 — A user account was enabled
type: windows-event
tags:
- windows-event
- security
aliases:
- '4722'
- Security 4722
- event 4722
- event id 4722
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4722 — A user account was enabled

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time user or computer object is enabled.

**What Windows writes:**

> A user account was enabled.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Target Account:
>  Security ID: {TargetSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}

| Field | Meaning |
|---|---|
| `TargetUserName` | the name of the account that was enabled. |
| `TargetDomainName` | target account's domain or computer name. |
| `TargetSid` | SID of account that was enabled. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID cannot be resolved, you will see the… |
| `SubjectUserSid` | SID of account that requested the "enable account" operation. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID cannot be… |
| `SubjectUserName` | the name of the account that requested the "enable account" operation. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID, for example, "4624: An account was… |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
