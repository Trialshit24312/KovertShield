---
title: Security 4656 — A handle to an object was requested
type: windows-event
tags:
- windows-event
- security
aliases:
- '4656'
- Security 4656
- event 4656
- event id 4656
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4656 — A handle to an object was requested

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

**What Windows writes:**

> A handle to an object was requested.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Object:
>  Object Server: {ObjectServer}
>  Object Type: {ObjectType}
>  Object Name: {ObjectName}
>  Handle ID: {HandleId}
>  Resource Attributes: {ResourceAttributes}
> Process Information:
>  Process ID: {ProcessId}
>  Process Name: {ProcessName}
> Access Request Information:
>  Transaction ID: {TransactionId}
>  Accesses: {AccessList}
>  Access Reasons: {AccessReason}
>  Access Mask: {AccessMask}
>  Privileges Used for Access Check: {PrivilegeList}
>  Restricted SID Count: {RestrictedSidCount}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of the account that did the action |
| `SubjectUserName` | Account that did the action |
| `SubjectDomainName` | Domain/PC of that account |
| `SubjectLogonId` | Logon session id - joins events from the same logon (matches TargetLogonId of the 4624) |
| `ObjectServer` |  |
| `ObjectType` | Kind of object |
| `ObjectName` | Object accessed (file, registry key, ...) |
| `HandleId` |  |
| `TransactionId` |  |
| `AccessList` | Access requested (readable list) |
| `AccessReason` |  |
| `AccessMask` | Access requested (bit mask) |
| `PrivilegeList` | Privileges used/assigned (SeDebugPrivilege etc.) |
| `RestrictedSidCount` |  |
| `ProcessId` | PID of the process involved (for 4688: the parent) |
| `ProcessName` | Full path of the process involved |
| `ResourceAttributes` |  |

**Rules that use it:** 12 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
