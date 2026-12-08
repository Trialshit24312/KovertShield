---
title: Security 4724 — An attempt was made to reset an account's password
type: windows-event
tags:
- windows-event
- security
aliases:
- '4724'
- Security 4724
- event 4724
- event id 4724
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4724 — An attempt was made to reset an account's password

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time an account attempted to reset the password for another account.

**What Windows writes:**

> An attempt was made to reset an account's password.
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
| `TargetUserName` | the name of the account for which password reset was requested. |
| `TargetDomainName` | target account's domain or computer name. |
| `TargetSid` | SID of account for which password reset was requested. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID cannot be… |
| `SubjectUserSid` | SID of account that made an attempt to reset Target's Account password. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID… |
| `SubjectUserName` | the name of the account that made an attempt to reset Target's Account password. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID, for example, "4624: An account was… |

**Rules that use it:** 0 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
