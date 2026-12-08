---
title: Security 4756 — A member was added to a security-enabled universal group
type: windows-event
tags:
- windows-event
- security
aliases:
- '4756'
- Security 4756
- event 4756
- event id 4756
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4756 — A member was added to a security-enabled universal group

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

Event 4756 is the same as 4732, but it is generated for a universal security group instead of a local security group. All event fields, XML, and recommendations are the same. The type of group is the only difference.
Event 4756(S) generates only for domain groups, so the Local sections in event 4732 do not apply.

**What Windows writes:**

> A member was added to a security-enabled universal group.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Member:
>  Security ID: {MemberSid}
>  Account Name: {MemberName}
> Group:
>  Security ID: {TargetSid}
>  Account Name: {TargetUserName}
>  Account Domain: {TargetDomainName}
> Additional Information:
>  Privileges: {PrivilegeList}
> Expiration time: {MembershipExpirationTime}

| Field | Meaning |
|---|---|
| `MemberName` | distinguished name of account that was added to the group. For example: "CN=Auditor,CN=Users,DC=contoso,DC=local". For local groups this field typically has… |
| `MemberSid` | SID of account that was added to the group. |
| `TargetUserName` | the name of the group to which new member was added. |
| `TargetDomainName` | domain or computer name of the group to which the new member was added. |
| `TargetSid` | SID of the group to which new member was added. |
| `SubjectUserSid` | SID of account that requested the "add member to the group" operation. |
| `SubjectUserName` | the name of the account that requested the "add member to the group" operation. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID, for example, "4624: An account was… |
| `PrivilegeList` | the list of user privileges which were used during the operation, for example, SeBackupPrivilege. This parameter might not be captured in the event, and in… |
| `MembershipExpirationTime` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
