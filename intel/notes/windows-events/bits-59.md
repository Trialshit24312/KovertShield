---
title: BITS 59 — BITS started the
type: windows-event
tags:
- windows-event
- bits
aliases:
- '59'
- BITS 59
- event 59
- event id 59
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# BITS 59 — BITS started the

**Log:** `Microsoft-Windows-Bits-Client/Operational` · **Provider:** Microsoft-Windows-Bits-Client · **Level:** Information

Background Intelligent Transfer jobs — abused for stealthy downloads and persistence.

**What Windows writes:**

> BITS started the {name} transfer job that is associated with the {url} URL.

| Field | Meaning |
|---|---|
| `transferId` |  |
| `name` |  |
| `Id` |  |
| `url` |  |
| `peer` |  |
| `fileTime` |  |
| `fileLength` |  |
| `bytesTotal` |  |
| `bytesTransferred` |  |
| `bytesTransferredFromPeer` |  |

**Rules that use it:** 0 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
