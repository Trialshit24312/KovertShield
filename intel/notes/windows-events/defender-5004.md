---
title: Defender 5004 — Event 5004
type: windows-event
tags:
- windows-event
- defender
aliases:
- '5004'
- Defender 5004
- event 5004
- event id 5004
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Defender 5004 — Event 5004

**Log:** `Microsoft-Windows-Windows Defender/Operational` · **Provider:** Microsoft-Windows-Windows Defender · **Level:** Information

Microsoft Defender Antivirus detections, actions, tamper and configuration changes.

**What Windows writes:**

> {Product Name} Real-time Protection feature configuration has changed.
>  Feature: {Feature Name}
>  Configuration: {Configuration}

| Field | Meaning |
|---|---|
| `Product Name` |  |
| `Product Version` |  |
| `Feature Name` |  |
| `Configuration` |  |
| `Unused` |  |
| `Feature ID` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
