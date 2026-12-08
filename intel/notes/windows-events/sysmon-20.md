---
title: Sysmon 20 — WmiEvent (WmiEventConsumer activity detected)
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '20'
- Sysmon 20
- event 20
- event id 20
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 20 — WmiEvent (WmiEventConsumer activity detected)

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

This event logs the **registration of WMI consumers**, recording the consumer name, log, and destination.

**What Windows writes:**

> WmiEventConsumer activity detected:
> RuleName: {RuleName}
> EventType: {EventType}
> UtcTime: {UtcTime}
> Operation: {Operation}
> User: {User}
> Name: {Name}
> Type: {Type}
> Destination: {Destination}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `EventType` | wmievent type |
| `UtcTime` | Time in UTC when event was created |
| `Operation` | wmievent filter operation |
| `User` | user that created the wmi consumer |
| `Name` | name of the consumer created |
| `Type` | Type of wmi consumer |
| `Destination` | command of consumer |

**Rules that use it:** 3 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
