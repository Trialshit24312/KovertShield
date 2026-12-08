---
title: Security 4719 — System audit policy was changed.
type: windows-event
tags:
- windows-event
- security
aliases:
- '4719'
- Security 4719
- event 4719
- event id 4719
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4719 — System audit policy was changed.

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates when the computer's audit policy changes.

**What Windows writes:**

> System audit policy was changed.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Audit Policy Change:
>  Category: {CategoryId}
>  Subcategory: {SubcategoryId}
>  Subcategory GUID: {SubcategoryGuid}
>  Changes: {AuditPolicyChanges}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account that made a change to local audit policy. |
| `SubjectUserName` | he name of the account that made a change to local audit policy. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID, for example, "4624: An account was… |
| `CategoryId` | the name of auditing Category which subcategory was changed. |
| `SubcategoryId` | the name of auditing Subcategory which was changed |
| `SubcategoryGuid` | the unique subcategory GUID |
| `AuditPolicyChanges` | changes which were made for "Subcategory" |
| `ClientProcessId` |  |
| `ClientProcessStartKey` |  |

**Rules that use it:** 2 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
