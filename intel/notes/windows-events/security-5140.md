---
title: Security 5140 — A network share object was accessed
type: windows-event
tags:
- windows-event
- security
aliases:
- '5140'
- Security 5140
- event 5140
- event id 5140
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 5140 — A network share object was accessed

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

**What Windows writes:**

> A network share object was accessed.
>  
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Network Information: 
>  Object Type: {ObjectType}
>  Source Address: {IpAddress}
>  Source Port: {IpPort}
>  
> Share Information:
>  Share Name: {ShareName}
>  Share Path: {ShareLocalPath}
> Access Request Information:
>  Access Mask: {AccessMask}
>  Accesses: {AccessList}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of the account that did the action |
| `SubjectUserName` | Account that did the action |
| `SubjectDomainName` | Domain/PC of that account |
| `SubjectLogonId` | Logon session id - joins events from the same logon (matches TargetLogonId of the 4624) |
| `ObjectType` | Kind of object |
| `IpAddress` | Source IP of a network logon (- or ::1 for local) |
| `IpPort` | Source port |
| `ShareName` | SMB share |
| `ShareLocalPath` |  |
| `AccessMask` | Access requested (bit mask) |
| `AccessList` | Access requested (readable list) |

**Rules that use it:** 1 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
