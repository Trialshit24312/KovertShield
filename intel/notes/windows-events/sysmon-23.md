---
title: Sysmon 23 — FileDelete (A file delete was detected)
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '23'
- Sysmon 23
- event 23
- event id 23
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 23 — FileDelete (A file delete was detected)

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

This event logs when a **file is deleted** by a process.

**What Windows writes:**

> File Delete archived:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> User: {User}
> Image: {Image}
> TargetFilename: {TargetFilename}
> Hashes: {Hashes}
> IsExecutable: {IsExecutable}
> Archived: {Archived}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that deleted the file |
| `ProcessId` | Process ID used by the os to identify the process that deleted the file |
| `User` | Name of the account who deleted the file. |
| `Image` | File path of the process that deleted the file |
| `TargetFilename` | full path name of the deleted file |
| `Hashes` | Hashes captured by sysmon driver of the deleted file |
| `IsExecutable` | TBD |
| `Archived` | States if the file was archived when deleted |

**Rules that use it:** 13 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
