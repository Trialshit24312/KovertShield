---
title: Security 4799 — A security-enabled local group membership was enumerated
type: windows-event
tags:
- windows-event
- security
aliases:
- '4799'
- Security 4799
- event 4799
- event id 4799
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4799 — A security-enabled local group membership was enumerated

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates when a process enumerates the members of a security-enabled local group on the computer or device. This event doesn't generate when group members were enumerated using Active Directory Users and Computers snap-in.

**What Windows writes:**

> A security-enabled local group membership was enumerated.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Group:
>  Security ID: {TargetSid}
>  Group Name: {TargetUserName}
>  Group Domain: {TargetDomainName}
> Process Information:
>  Process ID: {CallerProcessId}
>  Process Name: {CallerProcessName}

| Field | Meaning |
|---|---|
| `TargetUserName` | the name of the group which members were enumerated. |
| `TargetDomainName` | group's domain or computer name. |
| `TargetSid` | SID of the group which members were enumerated. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID cannot be resolved, you… |
| `SubjectUserSid` | SID of account that requested the "enumerate security-enabled local group members" operation. Event Viewer automatically tries to resolve SIDs and show the… |
| `SubjectUserName` | the name of the account that requested the "enumerate security-enabled local group members" operation. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID, for example, "4624: An account was… |
| `CallerProcessId` | hexadecimal Process ID of the process that enumerated the members of the group. Process ID (PID) is a number used by the operating system to uniquely identify… |
| `CallerProcessName` | full path and the name of the executable for the process. |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
