---
title: Sysmon 21 — WmiEvent (WmiEventConsumerToFilter activity detected)
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '21'
- Sysmon 21
- event 21
- event id 21
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 21 — WmiEvent (WmiEventConsumerToFilter activity detected)

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

When a consumer **binds to a filter**, this event logs the consumer name and filter path.

**What Windows writes:**

> WmiEventConsumerToFilter activity detected:
> RuleName: {RuleName}
> EventType: {EventType}
> UtcTime: {UtcTime}
> Operation: {Operation}
> User: {User}
> Consumer: {Consumer}
> Filter: {Filter}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `EventType` | wmievent type |
| `UtcTime` | Time in UTC when event was created |
| `Operation` | wmievent filter operation |
| `User` | user that created the wmi filter |
| `Consumer` | Consumer created to bind |
| `Filter` | Filter created to bind |

**Rules that use it:** 3 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
