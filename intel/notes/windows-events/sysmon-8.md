---
title: Sysmon 8 — CreateRemoteThread
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '8'
- Sysmon 8
- event 8
- event id 8
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 8 — CreateRemoteThread

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

The **CreateRemoteThread** event detects when a process creates a thread in another process. This technique is used by malware to inject code and hide in other processes. The event indicates the source and target process. It gives information on the code that will be run in the new thread: StartAddress, StartModule and StartFunction. Note that StartModule and StartFunction fields are inferred, they might be empty if the starting address is outside loaded modules or known exported functions.

**What Windows writes:**

> CreateRemoteThread detected:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> SourceProcessGuid: {SourceProcessGuid}
> SourceProcessId: {SourceProcessId}
> SourceImage: {SourceImage}
> TargetProcessGuid: {TargetProcessGuid}
> TargetProcessId: {TargetProcessId}
> TargetImage: {TargetImage}
> NewThreadId: {NewThreadId}
> StartAddress: {StartAddress}
> StartModule: {StartModule}
> StartFunction: {StartFunction}
> SourceUser: {SourceUser}
> TargetUser: {TargetUser}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `SourceProcessGuid` | Process Guid of the source process that created a thread in another process |
| `SourceProcessId` | Process ID used by the os to identify the source process that created a thread in another process |
| `SourceImage` | File path of the source process that created a thread in another process |
| `TargetProcessGuid` | Process Guid of the target process |
| `TargetProcessId` | Process ID used by the os to identify the target process |
| `TargetImage` | File path of the target process |
| `NewThreadId` | Id of the new thread created in the target process |
| `StartAddress` | New thread start address |
| `StartModule` | Start module determined from thread start address mapping to PEB loaded module list |
| `StartFunction` | Start function is reported if exact match to function in image export table |
| `SourceUser` | Name of the account of the source process that created a thread in another process. |
| `TargetUser` | Name of the account of the target process |

**Rules that use it:** 14 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
