---
title: Security 4798 — A user's local group membership was enumerated
type: windows-event
tags:
- windows-event
- security
aliases:
- '4798'
- Security 4798
- event 4798
- event id 4798
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4798 — A user's local group membership was enumerated

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates when a process enumerates a user's security-enabled local groups on a computer or device.

**What Windows writes:**

> A user's local group membership was enumerated.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> User:
>  Security ID: {TargetSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
> Process Information:
>  Process ID: {CallerProcessId}
>  Process Name: {CallerProcessName}

| Field | Meaning |
|---|---|
| `TargetUserName` | the name of the account whose groups were enumerated. |
| `TargetDomainName` | group's domain or computer name. |
| `TargetSid` | SID of the account whose groups were enumerated. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID cannot be resolved,… |
| `SubjectUserSid` | SID of account that requested the "enumerate user's security-enabled local groups" operation. |
| `SubjectUserName` | the name of the account that requested the "enumerate user's security-enabled local groups" operation. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID, for example, "4624: An account was… |
| `CallerProcessId` | hexadecimal Process ID of the process that enumerated the members of the group. Process ID (PID) is a number used by the operating system to uniquely identify… |
| `CallerProcessName` | full path and the name of the executable for the process. |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
