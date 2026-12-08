---
title: Sysmon 15 — FileCreateStreamHash
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '15'
- Sysmon 15
- event 15
- event id 15
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 15 — FileCreateStreamHash

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

This event logs when a **named file stream is created**, and it generates events that log the hash of the contents of the file to which the stream is assigned (the unnamed stream), as well as the contents of the named stream. There are malware variants that drop their executables or configuration settings via browser downloads, and this event is aimed at capturing that based on the browser attaching a Zone.Identifier "mark of the web" stream.

**What Windows writes:**

> File stream created:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> TargetFilename: {TargetFilename}
> CreationUtcTime: {CreationUtcTime}
> Hash: {Hash}
> Contents: {Contents}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that created the named file stream |
| `ProcessId` | Process ID used by the os to identify the process that created the named file stream |
| `Image` | File path of the process that created the named file stream |
| `TargetFilename` | Name of the file |
| `CreationUtcTime` | File download time |
| `Hash` | hash is a full hash of the file with the algorithms in the HashType field |
| `Contents` | Content of the file |
| `User` | Account the process runs as |

**Rules that use it:** 9 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
