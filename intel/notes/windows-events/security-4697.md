---
title: Security 4697 — A service was installed in the system
type: windows-event
tags:
- windows-event
- security
aliases:
- '4697'
- Security 4697
- event 4697
- event id 4697
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 4697 — A service was installed in the system

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

This event generates when new service was installed in the system.

**What Windows writes:**

> A service was installed in the system.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Account Domain: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}
> Service Information:
>  Service Name: {ServiceName}
>  Service File Name: {ServiceFileName}
>  Service Type: {ServiceType}
>  Service Start Type: {ServiceStartType}
>  Service Account: {ServiceAccount}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of account that was used to install the service. |
| `SubjectUserName` | the name of the account that was used to install the service. |
| `SubjectDomainName` | subject's domain or computer name. |
| `SubjectLogonId` | hexadecimal value that can help you correlate this event with recent events that might contain the same Logon ID |
| `ServiceName` | the name of installed service. |
| `ServiceFileName` | This is the fully rooted path to the file that the Service Control Manager will execute to start the service. |
| `ServiceType` | Indicates the type of service that was registered with the Service Control Manager. |
| `ServiceStartType` | The service start type can have one of the following values (see:https://msdn.microsoft.com/library/windows/desktop/ms682450(v=vs.85).aspx) |
| `ServiceAccount` | The security context that the service will run as when started. |
| `ClientProcessStartKey` |  |
| `ClientProcessId` |  |
| `ParentProcessId` |  |

**Rules that use it:** 21 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
