---
title: Security 5145 — A network share object was checked to see whether client can
  be granted desired access.
type: windows-event
tags:
- windows-event
- security
aliases:
- '5145'
- Security 5145
- event 5145
- event id 5145
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 5145 — A network share object was checked to see whether client can be granted desired access.

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time network share object (file or folder) was accessed.

**What Windows writes:**

> A network share object was checked to see whether client can be granted desired access.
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
>  Relative Target Name: {RelativeTargetName}
> Access Request Information:
>  Access Mask: {AccessMask}
>  Accesses: {AccessList}
> Access Check Results:
>  {AccessReason}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account that requested access to network share object. |
| `SubjectUserName` | the name of the account that requested access to network share object. |
| `SubjectDomainName` | subject's domain or computer name |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |
| `ObjectType` | The type of an object that was accessed during the operation. Always "File" for this event. |
| `IpAddress` | source IP address from which access was performed. |
| `IpPort` | source TCP or UDP port which was used from remote or local machine to request the access. |
| `ShareName` | the name of accessed network share. |
| `ShareLocalPath` | the full system (NTFS) path for accessed share. The format is: \??\PATH |
| `RelativeTargetName` | relative name of the accessed target file or folder. This file-path is relative to the network share. If access was requested for the share itself, then this… |
| `AccessMask` | the sum of hexadecimal values of requested access rights. See "Table 13. File access codes." |
| `AccessList` | the list of access rights which were requested by `user_sid`. These access rights depend on Object Type. |
| `AccessReason` | the list of access check results. |

**Rules that use it:** 18 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
