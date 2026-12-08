---
title: Sysmon 24 — Clipboard changed
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '24'
- Sysmon 24
- event 24
- event id 24
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 24 — Clipboard changed

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

**What Windows writes:**

> Clipboard changed:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> Image: {Image}
> Session: {Session}
> ClientInfo: {ClientInfo}
> Hashes: {Hashes}
> Archived: {Archived}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` |  |
| `UtcTime` |  |
| `ProcessGuid` | Sysmon id for the process - joins its events |
| `ProcessId` | PID of the process involved (for 4688: the parent) |
| `Image` | Full path of the process |
| `Session` |  |
| `ClientInfo` |  |
| `Hashes` | File hashes (algorithms set in the Sysmon config) |
| `Archived` |  |
| `User` | Account the process runs as |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
