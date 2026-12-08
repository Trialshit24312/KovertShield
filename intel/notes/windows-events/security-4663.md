---
title: Security 4663 — An attempt was made to access an object
type: windows-event
tags:
- windows-event
- security
aliases:
- '4663'
- Security 4663
- event 4663
- event id 4663
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4663 — An attempt was made to access an object

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

**What Windows writes:**

> An attempt was made to access an object.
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
>  Accesses: {AccessList}
>  Access Mask: {AccessMask}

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
| `AccessList` | Access requested (readable list) |
| `AccessMask` | Access requested (bit mask) |
| `ProcessId` | PID of the process involved (for 4688: the parent) |
| `ProcessName` | Full path of the process involved |
| `ResourceAttributes` |  |

**Rules that use it:** 15 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
