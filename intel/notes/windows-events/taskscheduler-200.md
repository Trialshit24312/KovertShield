---
title: TaskScheduler 200 — Actionstarted
type: windows-event
tags:
- windows-event
- taskscheduler
aliases:
- '200'
- TaskScheduler 200
- event 200
- event id 200
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# TaskScheduler 200 — Actionstarted

**Log:** `Operational` · **Provider:** Microsoft-Windows-TaskScheduler · **Level:** Information

Scheduled task registration, changes and runs — a top persistence method.

**What Windows writes:**

> Task Scheduler launched action "{ActionName}" in instance "{TaskInstanceId}" of task "{TaskName}".

| Field | Meaning |
|---|---|
| `TaskName` | Scheduled task path |
| `ActionName` |  |
| `TaskInstanceId` |  |
| `EnginePID` |  |

**Rules that use it:** 0 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
