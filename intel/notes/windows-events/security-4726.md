---
title: Security 4726 — A user account was deleted
type: windows-event
tags:
- windows-event
- security
aliases:
- '4726'
- Security 4726
- event 4726
- event id 4726
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4726 — A user account was deleted

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time user object was deleted. This event generates on domain controllers, member servers, and workstations.

**What Windows writes:**

> A user account was deleted.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Target Account:
>  Security ID: {TargetSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
> Additional Information:
>  Privileges {PrivilegeList}

| Field | Meaning |
|---|---|
| `TargetUserName` | the name of the account that was deleted. |
| `TargetDomainName` | target account's domain or computer name. |
| `TargetSid` | SID of account that was deleted. |
| `SubjectUserSid` | SID of account that requested the "delete user account" operation. Event Viewer automatically tries to resolve SIDs and show the account name. If the SID… |
| `SubjectUserName` | the name of the account that requested the "delete user account" operation. |
| `SubjectDomainName` | subject's domain or computer name |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID, for example, "4624: An account was… |
| `PrivilegeList` | the list of user privileges which were used during the operation, for example, SeBackupPrivilege. This parameter might not be captured in the event, and in… |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
