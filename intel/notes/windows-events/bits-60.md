---
title: BITS 60 — BITS stopped transferring the
type: windows-event
tags:
- windows-event
- bits
aliases:
- '60'
- BITS 60
- event 60
- event id 60
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# BITS 60 — BITS stopped transferring the

**Log:** `Microsoft-Windows-Bits-Client/Operational` · **Provider:** Microsoft-Windows-Bits-Client · **Level:** Information

Background Intelligent Transfer jobs — abused for stealthy downloads and persistence.

**What Windows writes:**

> BITS stopped transferring the {name} transfer job that is associated with the {url} URL. The status code is {hr}.

| Field | Meaning |
|---|---|
| `transferId` |  |
| `name` |  |
| `Id` |  |
| `url` |  |
| `peer` |  |
| `hr` |  |
| `fileTime` |  |
| `fileLength` |  |
| `bytesTotal` |  |
| `bytesTransferred` |  |
| `proxy` |  |
| `peerProtocolFlags` |  |
| `bytesTransferredFromPeer` |  |
| `AdditionalInfoHr` |  |
| `PeerContextInfo` |  |
| `bandwidthLimit` |  |
| `ignoreBandwidthLimitsOnLan` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
