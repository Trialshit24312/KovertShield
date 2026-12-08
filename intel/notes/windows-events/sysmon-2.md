---
title: Sysmon 2 — A process changed a file creation time
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '2'
- Sysmon 2
- event 2
- event id 2
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 2 — A process changed a file creation time

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

The change **file creation time** event is registered when a file creation time is explicitly modified by a process. This event helps tracking the real creation time of a file. Attackers may change the file creation time of a backdoor to make it look like it was installed with the operating system. Note that many processes legitimately change the creation time of a file; it does not necessarily indicate malicious activity.

**What Windows writes:**

> File creation time changed:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> TargetFilename: {TargetFilename}
> CreationUtcTime: {CreationUtcTime}
> PreviousCreationUtcTime: {PreviousCreationUtcTime}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that changed the file creation time |
| `ProcessId` | Process ID used by the os to identify the process changing the file creation time |
| `Image` | File path of the process that changed the file creation time |
| `TargetFilename` | full path name of the file |
| `CreationUtcTime` | new creation time of the file |
| `PreviousCreationUtcTime` | previous creation time of the file |
| `User` | Name of the account who changed the file creation time of a file |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
