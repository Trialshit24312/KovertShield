---
title: Defender 5013 — Tamper Protection
type: windows-event
tags:
- windows-event
- defender
aliases:
- '5013'
- Defender 5013
- event 5013
- event id 5013
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Defender 5013 — Tamper Protection

**Log:** `Microsoft-Windows-Windows Defender/Operational` · **Provider:** Microsoft-Windows-Windows Defender · **Level:** Information

Microsoft Defender Antivirus detections, actions, tamper and configuration changes.

**What Windows writes:**

> Tamper Protection {Changed Type} a change to {Product Name}.
>  Value: {Value}

| Field | Meaning |
|---|---|
| `Product Name` |  |
| `Product Version` |  |
| `Changed Type` |  |
| `Value` |  |

**Rules that use it:** 1 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
