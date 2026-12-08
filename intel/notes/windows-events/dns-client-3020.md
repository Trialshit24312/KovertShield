---
title: DNS-Client 3020 — Query response for name
type: windows-event
tags:
- windows-event
- dns-client
aliases:
- '3020'
- DNS-Client 3020
- event 3020
- event id 3020
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# DNS-Client 3020 — Query response for name

**Log:** `Microsoft-Windows-DNS Client Events/Operational` · **Provider:** Microsoft-Windows-DNS-Client · **Level:** Information

DNS queries made by the PC (when the operational log is enabled).

**What Windows writes:**

> Query response for name {QueryName}, type {QueryType}, interface index {NetworkIndex} and network index {InterfaceIndex} returned {Status} with results {QueryResults}, client PID {ClientPID}, query blob {QueryBlob}

| Field | Meaning |
|---|---|
| `QueryName` | DNS name looked up |
| `QueryType` |  |
| `NetworkIndex` |  |
| `InterfaceIndex` |  |
| `Status` | NTSTATUS failure code (e.g. 0xC000006D bad user/password) |
| `QueryResults` | Addresses returned |
| `ClientPID` |  |
| `QueryBlob` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
