---
title: Security 4740 — A user account was locked out
type: windows-event
tags:
- windows-event
- security
aliases:
- '4740'
- Security 4740
- event 4740
- event id 4740
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4740 — A user account was locked out

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time a user account is locked out. For user accounts, this event generates on domain controllers, member servers, and workstations.

**What Windows writes:**

> A user account was locked out.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Account That Was Locked Out:
>  Security ID: {TargetSid}
>  Account Name: {TargetUserName}
> Additional Information:
>  Caller Computer Name: {TargetDomainName}

| Field | Meaning |
|---|---|
| `TargetUserName` | the name of the account that was locked out. |
| `TargetDomainName` | the name of computer account from which logon attempt was received and after which target account was locked out. |
| `TargetSid` | SID of account that was locked out. |
| `SubjectUserSid` | SID of account that performed the lockout operation. |
| `SubjectUserName` | the name of the account that performed the lockout operation. |
| `SubjectDomainName` | domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID, for example, "4624: An account was… |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
