---
title: Defender 5007 — Event 5007
type: windows-event
tags:
- windows-event
- defender
aliases:
- '5007'
- Defender 5007
- event 5007
- event id 5007
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Defender 5007 — Event 5007

**Log:** `Microsoft-Windows-Windows Defender/Operational` · **Provider:** Microsoft-Windows-Windows Defender · **Level:** Information

Microsoft Defender Antivirus detections, actions, tamper and configuration changes.

**What Windows writes:**

> {Product Name} Configuration has changed. If this is an unexpected event you should review the settings as this may be the result of malware.
>  Old value: {Old Value}
>  New value: {New Value}

| Field | Meaning |
|---|---|
| `Product Name` |  |
| `Product Version` |  |
| `Old Value` |  |
| `New Value` |  |

**Rules that use it:** 4 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
