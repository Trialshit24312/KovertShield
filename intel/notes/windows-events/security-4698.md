---
title: Security 4698 — A scheduled task was created
type: windows-event
tags:
- windows-event
- security
aliases:
- '4698'
- Security 4698
- event 4698
- event id 4698
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4698 — A scheduled task was created

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates every time a new scheduled task is created.

**What Windows writes:**

> A scheduled task was created.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Task Information:
>  Task Name: {TaskName}
>  Task Content: {TaskContent}
> Other Information:
>  ProcessCreationTime: {ClientProcessStartKey}
>  ClientProcessId: {ClientProcessId}
>  ParentProcessId: {ParentProcessId}
>  FQDN: {RpcCallClientLocality}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account that requested the "create scheduled task" operation. |
| `SubjectUserName` | the name of the account that requested the "create scheduled task" operation. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |
| `TaskName` | new scheduled task name. |
| `TaskContent` | the XML content of the new task. |
| `ClientProcessStartKey` |  |
| `ClientProcessId` |  |
| `ParentProcessId` |  |
| `RpcCallClientLocality` |  |
| `FQDN` |  |

**Rules that use it:** 2 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
