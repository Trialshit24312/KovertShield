---
title: Sysmon 9 — RawAccessRead
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '9'
- Sysmon 9
- event 9
- event id 9
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 9 — RawAccessRead

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

The **RawAccessRead** event detects when a process conducts reading operations from the drive using the .\ denotation. This technique is often used by malware for data exfiltration of files that are locked for reading, as well as to avoid file access auditing tools. The event indicates the source process and target device.

**What Windows writes:**

> RawAccessRead detected:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> Device: {Device}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that conducted reading operations from the drive |
| `ProcessId` | Process ID used by the os to identify the process that conducted reading operations from the drive |
| `Image` | File path of the process that conducted reading operations from the drive |
| `Device` | Target device |
| `User` | Name of the account of the process that conducted reading operations from the drive |

**Rules that use it:** 1 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
