---
title: Eventlog 104 — A log file was cleared
type: windows-event
tags:
- windows-event
- eventlog
aliases:
- '104'
- Eventlog 104
- event 104
- event id 104
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Eventlog 104 — A log file was cleared

**Log:** `System` · **Provider:** Microsoft-Windows-Eventlog · **Level:** Information

The event log service itself: log cleared (1102/104), service shutdown — anti-forensics.

This event generates every time a log files is cleared

**What Windows writes:**

> The {Channel} log file was cleared.

| Field | Meaning |
|---|---|
| `SubjectUserName` | The name of the account that cleared the log file |
| `SubjectDomainName` | Subject's domain or computer name |
| `Channel` | Name of Log file cleared |
| `BackupPath` |  |
| `ClientProcessId` |  |
| `ClientProcessStartKey` |  |

**Rules that use it:** 2 SigmaHQ and 2 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
