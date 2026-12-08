---
title: Sysmon 18 — PipeEvent (Pipe Connected)
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '18'
- Sysmon 18
- event 18
- event id 18
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 18 — PipeEvent (Pipe Connected)

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

This event logs when a **named pipe connection** is made between a client and a server.

**What Windows writes:**

> Pipe Connected:
> RuleName: {RuleName}
> EventType: {EventType}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> PipeName: {PipeName}
> Image: {Image}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `EventType` | TBD |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that connected the pipe |
| `ProcessId` | Process ID used by the os to identify the process that connected the pipe |
| `PipeName` | Name of the pipe connecged |
| `Image` | File path of the process that connected the pipe |
| `User` | The name of the account that made a named pipe connection. |

**Rules that use it:** 18 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
