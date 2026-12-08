---
title: Security 4616 — The system time was changed
type: windows-event
tags:
- windows-event
- security
aliases:
- '4616'
- Security 4616
- event 4616
- event id 4616
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4616 — The system time was changed

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

**What Windows writes:**

> The system time was changed.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Process Information:
>  Process ID: {ProcessId}
>  Name: {ProcessName}
> Previous Time: {PreviousTime}
> New Time: {NewTime}
> This event is generated when the system time is changed. It is normal for the Windows Time Service, which runs with System privilege, to change the system time on a regular basis. Other system time changes may be indicative of attempts to tamper with the computer.

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of the account that did the action |
| `SubjectUserName` | Account that did the action |
| `SubjectDomainName` | Domain/PC of that account |
| `SubjectLogonId` | Logon session id - joins events from the same logon (matches TargetLogonId of the 4624) |
| `PreviousTime` |  |
| `NewTime` |  |
| `ProcessId` | PID of the process involved (for 4688: the parent) |
| `ProcessName` | Full path of the process involved |

**Rules that use it:** 1 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
