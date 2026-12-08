---
title: TaskScheduler 201 — Actioncompleted
type: windows-event
tags:
- windows-event
- taskscheduler
aliases:
- '201'
- TaskScheduler 201
- event 201
- event id 201
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# TaskScheduler 201 — Actioncompleted

**Log:** `Operational` · **Provider:** Microsoft-Windows-TaskScheduler · **Level:** Information

Scheduled task registration, changes and runs — a top persistence method.

**What Windows writes:**

> Task Scheduler successfully completed task "{TaskName}" , instance "{TaskInstanceId}" , action "{ActionName}" with return code {ResultCode}.

| Field | Meaning |
|---|---|
| `TaskName` | Scheduled task path |
| `TaskInstanceId` |  |
| `ActionName` |  |
| `ResultCode` |  |
| `EnginePID` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
