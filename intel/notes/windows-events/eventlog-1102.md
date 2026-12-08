---
title: Eventlog 1102 — The audit log was cleared
type: windows-event
tags:
- windows-event
- eventlog
aliases:
- '1102'
- Eventlog 1102
- event 1102
- event id 1102
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Eventlog 1102 — The audit log was cleared

**Log:** `Security` · **Provider:** Microsoft-Windows-Eventlog · **Level:** Information

The event log service itself: log cleared (1102/104), service shutdown — anti-forensics.

This event generates every time Windows Security audit log files is cleared

**What Windows writes:**

> The audit log was cleared.
> Subject:
>  Security ID: {SubjectUserSid}
>  Account Name: {SubjectUserName}
>  Domain Name: {SubjectDomainName}
>  Logon ID: {SubjectLogonId}

| Field | Meaning |
|---|---|
| `SubjectUserSid` | SID of the account that cleared the system security audit log |
| `SubjectUserName` | The name of the account that cleared the system security audit log |
| `SubjectDomainName` | Subject's domain or computer name |
| `SubjectLogonId` | Logon ID of the subject's logon session |
| `ClientProcessId` |  |
| `ClientProcessStartKey` |  |

**Rules that use it:** 1 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
