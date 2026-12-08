---
title: Sysmon 14 — RegistryEvent (Key and Value Rename)
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '14'
- Sysmon 14
- event 14
- event id 14
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 14 — RegistryEvent (Key and Value Rename)

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

**Registry key and value rename** operations map to this event type, recording the new name of the key or value that was renamed.

**What Windows writes:**

> Registry object renamed:
> RuleName: {RuleName}
> EventType: {EventType}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> TargetObject: {TargetObject}
> NewName: {NewName}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `EventType` | registry event. Registry key and value renamed |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that renamed a registry value and key |
| `ProcessId` | Process ID used by the os to identify the process that renamed a registry value and key |
| `Image` | File path of the process that renamed a registry value and key |
| `TargetObject` | complete path of the registry key |
| `NewName` | new name of the registry key |
| `User` | The name of the account that renamed a registry key or value. |

**Rules that use it:** 32 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
