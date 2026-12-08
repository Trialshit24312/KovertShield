---
title: TaskScheduler 106 — Taskregistered
type: windows-event
tags:
- windows-event
- taskscheduler
aliases:
- '106'
- TaskScheduler 106
- event 106
- event id 106
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# TaskScheduler 106 — Taskregistered

**Log:** `Operational` · **Provider:** Microsoft-Windows-TaskScheduler · **Level:** Information

Scheduled task registration, changes and runs — a top persistence method.

**What Windows writes:**

> User "{UserContext}" registered Task Scheduler task "{TaskName}"

| Field | Meaning |
|---|---|
| `TaskName` | Scheduled task path |
| `UserContext` |  |

**Rules that use it:** 0 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
