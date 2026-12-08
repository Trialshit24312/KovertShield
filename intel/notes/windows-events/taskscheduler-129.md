---
title: TaskScheduler 129 — CreatedTaskProcess
type: windows-event
tags:
- windows-event
- taskscheduler
aliases:
- '129'
- TaskScheduler 129
- event 129
- event id 129
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# TaskScheduler 129 — CreatedTaskProcess

**Log:** `Operational` · **Provider:** Microsoft-Windows-TaskScheduler · **Level:** Information

Scheduled task registration, changes and runs — a top persistence method.

**What Windows writes:**

> Task Scheduler launch task "{TaskName}" , instance "{Path}" with process ID {ProcessID}.

| Field | Meaning |
|---|---|
| `TaskName` | Scheduled task path |
| `Path` | Script file path |
| `ProcessID` |  |
| `Priority` |  |

**Rules that use it:** 2 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
