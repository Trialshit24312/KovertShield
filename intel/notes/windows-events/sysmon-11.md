---
title: Sysmon 11 — FileCreate
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '11'
- Sysmon 11
- event 11
- event id 11
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 11 — FileCreate

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

**File create** operations are logged when a file is created or overwritten. This event is useful for monitoring autostart locations, like the Startup folder, as well as temporary and download directories, which are common places malware drops during initial infection.

**What Windows writes:**

> File created:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> TargetFilename: {TargetFilename}
> CreationUtcTime: {CreationUtcTime}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that created the file |
| `ProcessId` | Process ID used by the os to identify the process that created the file (child) |
| `Image` | File path of the process that created the file |
| `TargetFilename` | Name of the file |
| `CreationUtcTime` | File creation time |
| `User` | Name of the account who created the file |

**Rules that use it:** 176 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
