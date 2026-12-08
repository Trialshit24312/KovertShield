---
title: TaskScheduler 141 — Taskregistrationdeleted
type: windows-event
tags:
- windows-event
- taskscheduler
aliases:
- '141'
- TaskScheduler 141
- event 141
- event id 141
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# TaskScheduler 141 — Taskregistrationdeleted

**Log:** `Operational` · **Provider:** Microsoft-Windows-TaskScheduler · **Level:** Information

Scheduled task registration, changes and runs — a top persistence method.

**What Windows writes:**

> User "{UserName}" deleted Task Scheduler task "{TaskName}"

| Field | Meaning |
|---|---|
| `TaskName` | Scheduled task path |
| `UserName` |  |

**Rules that use it:** 1 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
