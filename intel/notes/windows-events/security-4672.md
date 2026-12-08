---
title: Security 4672 — Special privileges assigned to new logon
type: windows-event
tags:
- windows-event
- security
aliases:
- '4672'
- Security 4672
- event 4672
- event id 4672
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4672 — Special privileges assigned to new logon

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates for new account logons if any of the following sensitive privileges are assigned to the new logon session:

**What Windows writes:**

> Special privileges assigned to new logon.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Privileges: {PrivilegeList}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account to which special privileges were assigned |
| `SubjectUserName` | the name of the account to which special privileges were assigned |
| `SubjectDomainName` | subject's domain or computer name |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |
| `PrivilegeList` | the list of sensitive privileges, assigned to the new logon. |

**Rules that use it:** 1 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
