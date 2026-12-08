---
title: BITS 3 — The BITS service created a new job
type: windows-event
tags:
- windows-event
- bits
aliases:
- '3'
- BITS 3
- event 3
- event id 3
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# BITS 3 — The BITS service created a new job

**Log:** `Microsoft-Windows-Bits-Client/Operational` · **Provider:** Microsoft-Windows-Bits-Client · **Level:** Information

Background Intelligent Transfer jobs — abused for stealthy downloads and persistence.

**What Windows writes:**

> The BITS service created a new job.
> Transfer job: {jobTitle}
> Job ID: {jobId}
> Owner: {jobOwner}
> Process Path: {processPath}
> Process ID: {processId}

| Field | Meaning |
|---|---|
| `jobTitle` |  |
| `jobId` |  |
| `jobOwner` |  |
| `processPath` |  |
| `processId` |  |
| `ClientProcessStartKey` |  |

**Rules that use it:** 2 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
