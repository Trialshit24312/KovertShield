---
title: DNS-Client 3008 — DNS query is completed for the name
type: windows-event
tags:
- windows-event
- dns-client
aliases:
- '3008'
- DNS-Client 3008
- event 3008
- event id 3008
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# DNS-Client 3008 — DNS query is completed for the name

**Log:** `Microsoft-Windows-DNS Client Events/Operational` · **Provider:** Microsoft-Windows-DNS-Client · **Level:** Information

DNS queries made by the PC (when the operational log is enabled).

**What Windows writes:**

> DNS query is completed for the name {QueryName}, type {QueryType}, query options {QueryOptions} with status {QueryStatus} Results {QueryResults}

| Field | Meaning |
|---|---|
| `QueryName` | DNS name looked up |
| `QueryType` |  |
| `QueryOptions` |  |
| `QueryStatus` |  |
| `QueryResults` | Addresses returned |

**Rules that use it:** 6 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
