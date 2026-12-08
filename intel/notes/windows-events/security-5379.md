---
title: Security 5379 — Credential Manager credentials were read
type: windows-event
tags:
- windows-event
- security
aliases:
- '5379'
- Security 5379
- event 5379
- event id 5379
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 5379 — Credential Manager credentials were read

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event occurs when a user performs a read operation on stored credentials in Credential Manager.

**What Windows writes:**

> Credential Manager credentials were read.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
>  Read Operation: {ReadOperation}
> This event occurs when a user performs a read operation on stored credentials in Credential Manager.

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account that performed a read operation on stored credentials in CM |
| `SubjectUserName` | the name of the account that performed a read operation on stored credentials in CM |
| `SubjectDomainName` | subject's domain or computer name |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |
| `TargetName` | stored credentials that were read |
| `Type` |  |
| `CountOfCredentialsReturned` |  |
| `ReadOperation` |  |
| `ReturnCode` |  |
| `ProcessCreationTime` |  |
| `ClientProcessId` |  |

**Rules that use it:** 3 SigmaHQ and 2 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
