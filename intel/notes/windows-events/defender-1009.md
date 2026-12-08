---
title: Defender 1009 — Event 1009
type: windows-event
tags:
- windows-event
- defender
aliases:
- '1009'
- Defender 1009
- event 1009
- event id 1009
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Defender 1009 — Event 1009

**Log:** `Microsoft-Windows-Windows Defender/Operational` · **Provider:** Microsoft-Windows-Windows Defender · **Level:** Information

Microsoft Defender Antivirus detections, actions, tamper and configuration changes.

**What Windows writes:**

> {Product Name} has restored an item from quarantine.
>  For more information please see the following:
> {FWLink}
>  Name: {Threat Name}
>  ID: {Threat ID}
>  Severity: {Severity Name}
>  Category: {Category Name}
>  User: {Domain}\{User}
>  Security intelligence Version: {Security intelligence Version}
>  Engine Version: {Engine Version}

| Field | Meaning |
|---|---|
| `Product Name` |  |
| `Product Version` |  |
| `Unused` |  |
| `Unused2` |  |
| `Unused3` |  |
| `Unused4` |  |
| `Unused5` |  |
| `Domain` |  |
| `User` | Account the process runs as |
| `SID` |  |
| `Threat Name` |  |
| `Threat ID` |  |
| `Severity ID` |  |
| `Category ID` |  |
| `FWLink` |  |
| `Path` | Script file path |
| `Unused6` |  |
| `Unused7` |  |
| `Unused8` |  |
| `Unused9` |  |
| `Unused10` |  |
| `Unused11` |  |
| `Unused12` |  |
| `Unused13` |  |
| `Severity Name` |  |
| `Category Name` |  |
| `Security intelligence Version` |  |
| `Engine Version` |  |

**Rules that use it:** 1 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
