---
title: Sysmon 12 — RegistryEvent (Object create and delete)
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '12'
- Sysmon 12
- event 12
- event id 12
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 12 — RegistryEvent (Object create and delete)

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

**Registry key and value create and delete** operations map to this event type, which can be useful for monitoring for changes to Registry autostart locations, or specific malware registry modifications.

**What Windows writes:**

> Registry object added or deleted:
> RuleName: {RuleName}
> EventType: {EventType}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> TargetObject: {TargetObject}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `EventType` | registry event. Either Create or Delete |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that created or deleted a registry key |
| `ProcessId` | Process ID used by the os to identify the process that created or deleted a registry key |
| `Image` | File path of the process that created or deleted a registry key |
| `TargetObject` | complete path of the registry key |
| `User` | The name of the account that created or deleted a registry key or value |

**Rules that use it:** 43 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
