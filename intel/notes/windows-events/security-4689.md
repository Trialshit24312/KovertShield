---
title: Security 4689 — A process has exited
type: windows-event
tags:
- windows-event
- security
aliases:
- '4689'
- Security 4689
- event 4689
- event id 4689
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4689 — A process has exited

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time a process has exited.

**What Windows writes:**

> A process has exited.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Process Information:
>  Process ID: {ProcessId}
>  Process Name: {ProcessName}
>  Exit Status: {Status}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account that requested the "terminate process" operation. |
| `SubjectUserName` | the name of the account that requested the "terminate process" operation. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID, for example, "4624: An account was… |
| `Status` | hexadecimal exit code of exited/terminated process. |
| `ProcessId` | hexadecimal Process ID of the ended/terminated process. |
| `ProcessName` | full path and the executable name of the exited/terminated process. |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
