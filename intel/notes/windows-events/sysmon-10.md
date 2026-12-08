---
title: Sysmon 10 — ProcessAccess
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '10'
- Sysmon 10
- event 10
- event id 10
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 10 — ProcessAccess

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

The **process accessed** event reports when a process opens another process, an operation that's often followed by information queries or reading and writing the address space of the target process. This enables detection of hacking tools that read the memory contents of processes like Local Security Authority (Lsass.exe) in order to steal credentials for use in Pass-the-Hash attacks. Enabling it can generate significant amounts of logging if there are diagnostic utilities active that repeatedly open processes to query their state, so it generally should only be done so with filters that remove expected accesses.

**What Windows writes:**

> Process accessed:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> SourceProcessGUID: {SourceProcessGUID}
> SourceProcessId: {SourceProcessId}
> SourceThreadId: {SourceThreadId}
> SourceImage: {SourceImage}
> TargetProcessGUID: {TargetProcessGUID}
> TargetProcessId: {TargetProcessId}
> TargetImage: {TargetImage}
> GrantedAccess: {GrantedAccess}
> CallTrace: {CallTrace}
> SourceUser: {SourceUser}
> TargetUser: {TargetUser}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `SourceProcessGUID` |  |
| `SourceProcessId` | Process ID used by the os to identify the source process that opened another process. Derived partially from the EPROCESS kernel structure |
| `SourceThreadId` | ID of the specific thread inside of the source process that opened another process |
| `SourceImage` | File path of the source process that created a thread in another process |
| `TargetProcessGUID` |  |
| `TargetProcessId` | Process ID used by the os to identify the target process |
| `TargetImage` | File path of the target process |
| `GrantedAccess` | The access flags (bitmask) associated with the process rights requested for the target process |
| `CallTrace` | Stack trace of where open process is called. Included is the DLL and the relative virtual address of the functions in the call stack right before the open… |
| `SourceUser` | Name of the account of the source process that created a thread in another process. |
| `TargetUser` | Name of the account of the target process |

**Rules that use it:** 27 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
