---
title: Sysmon 22 — DNSEvent (DNS query)
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '22'
- Sysmon 22
- event 22
- event id 22
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 22 — DNSEvent (DNS query)

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

This event generates when a process executes a **DNS query**, whether the result is successful or fails, cached or not.

**What Windows writes:**

> Dns query:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ProcessGuid: {ProcessGuid}
> ProcessId: {ProcessId}
> QueryName: {QueryName}
> QueryStatus: {QueryStatus}
> QueryResults: {QueryResults}
> Image: {Image}
> User: {User}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `ProcessGuid` | Process Guid of the process that executed the DNS query |
| `ProcessId` | Process id of the process that executed the DNS query |
| `QueryName` | DNS query name |
| `QueryStatus` | DNS query status |
| `QueryResults` | DNS query results |
| `Image` | The full path related to the process that executed the DNS query |
| `User` | The name of the account that executes a DNS Query. |

**Rules that use it:** 24 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
