---
title: Defender 5001 — Event 5001
type: windows-event
tags:
- windows-event
- defender
aliases:
- '5001'
- Defender 5001
- event 5001
- event id 5001
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Defender 5001 — Event 5001

**Log:** `Microsoft-Windows-Windows Defender/Operational` · **Provider:** Microsoft-Windows-Windows Defender · **Level:** Information

Microsoft Defender Antivirus detections, actions, tamper and configuration changes.

**What Windows writes:**

> {Product Name} Real-time Protection scanning for malware and other potentially unwanted software was disabled.

| Field | Meaning |
|---|---|
| `Product Name` |  |
| `Product Version` |  |

**Rules that use it:** 1 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
