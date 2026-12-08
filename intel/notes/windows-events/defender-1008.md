---
title: Defender 1008 — Event 1008
type: windows-event
tags:
- windows-event
- defender
aliases:
- '1008'
- Defender 1008
- event 1008
- event id 1008
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Defender 1008 — Event 1008

**Log:** `Microsoft-Windows-Windows Defender/Operational` · **Provider:** Microsoft-Windows-Windows Defender · **Level:** Error

Microsoft Defender Antivirus detections, actions, tamper and configuration changes.

**What Windows writes:**

> {Product Name} has encountered an error when taking action on malware or other potentially unwanted software.
>  For more information please see the following:
> {FWLink}
>  User: {Domain}\{User}
>  Name: {Threat Name}
>  ID: {Threat ID}
>  Severity: {Severity Name}
>  Category: {Category Name}
>  Path: {Path}
>  Action: {Cleaning Action}
>  Error Code: {Error Code}
>  Error description: {Error Description}
>  Status: {Status Description}
>  Security intelligence Version: {Security intelligence Version}
>  Engine Version: {Engine Version}

| Field | Meaning |
|---|---|
| `Product Name` |  |
| `Product Version` |  |
| `Detection ID` |  |
| `Unused` |  |
| `Unused2` |  |
| `Status Code` |  |
| `Status Description` |  |
| `Domain` |  |
| `User` | Account the process runs as |
| `SID` |  |
| `Threat Name` |  |
| `Threat ID` |  |
| `Severity ID` |  |
| `Category ID` |  |
| `FWLink` |  |
| `Path` | Script file path |
| `Unused3` |  |
| `Unused4` |  |
| `Cleaning Action Index` |  |
| `Cleaning Action` |  |
| `Error Code` |  |
| `Error Description` |  |
| `Unused5` |  |
| `Unused6` |  |
| `Severity Name` |  |
| `Category Name` |  |
| `Security intelligence Version` |  |
| `Engine Version` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
