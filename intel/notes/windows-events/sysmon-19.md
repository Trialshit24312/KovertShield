---
title: Sysmon 19 — WmiEvent (WmiEventFilter activity detected)
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '19'
- Sysmon 19
- event 19
- event id 19
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 19 — WmiEvent (WmiEventFilter activity detected)

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

When a **WMI event filter is registered**, which is a method used by malware to execute, this event logs the WMI namespace, filter name and filter expression.

**What Windows writes:**

> WmiEventFilter activity detected:
> RuleName: {RuleName}
> EventType: {EventType}
> UtcTime: {UtcTime}
> Operation: {Operation}
> User: {User}
> EventNamespace: {EventNamespace}
> Name: {Name}
> Query: {Query}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `EventType` | wmievent type |
| `UtcTime` | Time in UTC when event was created |
| `Operation` | wmievent filter operation |
| `User` | user that created the wmi filter |
| `EventNamespace` | event namespace where the wmi clas |
| `Name` | Wmi filter name being created |
| `Query` | wmi filter query |

**Rules that use it:** 3 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
