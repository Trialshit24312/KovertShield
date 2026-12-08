---
title: Sysmon 13 — RegistryEvent (Value Set)
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '13'
- Sysmon 13
- event 13
- event id 13
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 13 — RegistryEvent (Value Set)

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

This Registry event type identifies **Registry value modifications**. The event records the value written for Registry values of type DWORD and QWORD.

**What Windows writes:**

> Registry value set:
> RuleName: {RuleName}
> EventType: {EventType}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> TargetObject: {TargetObject}
> Details: {Details}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `EventType` | registry event. Registry values modifications |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that modified a registry value |
| `ProcessId` | Process ID used by the os to identify the process that that modified a registry value |
| `Image` | File path of the process that that modified a registry value |
| `TargetObject` | complete path of the registry key |
| `Details` | Details added to the registry key |
| `User` | The name of the account that modified a registry value. |

**Rules that use it:** 244 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
