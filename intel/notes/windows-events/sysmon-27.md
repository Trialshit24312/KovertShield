---
title: Sysmon 27 — File Block Executable
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '27'
- Sysmon 27
- event 27
- event id 27
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 27 — File Block Executable

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

**What Windows writes:**

> File Block Executable:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> User: {User}
> Image: {Image}
> TargetFilename: {TargetFilename}
> Hashes: {Hashes}

| Field | Meaning |
|---|---|
| `RuleName` |  |
| `UtcTime` |  |
| `ProcessGuid` | Sysmon id for the process - joins its events |
| `ProcessId` | PID of the process involved (for 4688: the parent) |
| `User` | Account the process runs as |
| `Image` | Full path of the process |
| `TargetFilename` | File created / deleted |
| `Hashes` | File hashes (algorithms set in the Sysmon config) |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
