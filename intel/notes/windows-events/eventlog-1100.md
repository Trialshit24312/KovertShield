---
title: Eventlog 1100 — Windows Event Log service has shut down
type: windows-event
tags:
- windows-event
- eventlog
aliases:
- '1100'
- Eventlog 1100
- event 1100
- event id 1100
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Eventlog 1100 — Windows Event Log service has shut down

**Log:** `Security` · **Provider:** Microsoft-Windows-Eventlog · **Level:** Information

The event log service itself: log cleared (1102/104), service shutdown — anti-forensics.

This event generates every time Windows Event Log service has shut down

**What Windows writes:**

> The event logging service has shut down.

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
