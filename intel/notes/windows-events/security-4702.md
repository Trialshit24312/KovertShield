---
title: Security 4702 — A scheduled task was updated
type: windows-event
tags:
- windows-event
- security
aliases:
- '4702'
- Security 4702
- event 4702
- event id 4702
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4702 — A scheduled task was updated

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time scheduled task was updated/changed.

**What Windows writes:**

> A scheduled task was updated.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Task Information:
>  Task Name: {TaskName}
>  Task New Content: {TaskContentNew}
> Other Information:
>  ProcessCreationTime: {ClientProcessStartKey}
>  ClientProcessId: {ClientProcessId}
>  ParentProcessId: {ParentProcessId}
>  FQDN: {RpcCallClientLocality}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account that requested the "change/update scheduled task" operation. |
| `SubjectUserName` | the name of the account that requested the "change/update scheduled task" operation. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might |
| `TaskName` | updated/changed scheduled task name. |
| `TaskContentNew` | the new XML for the updated task. |
| `ClientProcessStartKey` |  |
| `ClientProcessId` |  |
| `ParentProcessId` |  |
| `RpcCallClientLocality` |  |
| `FQDN` |  |

**Rules that use it:** 2 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
