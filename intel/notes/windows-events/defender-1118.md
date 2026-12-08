---
title: Defender 1118 — Event 1118
type: windows-event
tags:
- windows-event
- defender
aliases:
- '1118'
- Defender 1118
- event 1118
- event id 1118
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Defender 1118 — Event 1118

**Log:** `Microsoft-Windows-Windows Defender/Operational` · **Provider:** Microsoft-Windows-Windows Defender · **Level:** Information

Microsoft Defender Antivirus detections, actions, tamper and configuration changes.

**What Windows writes:**

> {Product Name} has encountered a non-critical error when taking action on malware or other potentially unwanted software.
>  For more information please see the following:
> {FWLink}
>  Name: {Threat Name}
>  ID: {Threat ID}
>  Severity: {Severity Name}
>  Category: {Category Name}
>  Path: {Path}
>  Detection Origin: {Origin Name}
>  Detection Type: {Type Name}
>  Detection Source: {Source Name}
>  User: {Remediation User}
>  Process Name: {Process Name}
>  Action: {Action Name}
>  Action Status: {Additional Actions String}
>  Error Code: {Error Code}
>  Error description: {Error Description}
>  Security intelligence Version: {Security intelligence Version}
>  Engine Version: {Engine Version}

| Field | Meaning |
|---|---|
| `Product Name` |  |
| `Product Version` |  |
| `Detection ID` |  |
| `Detection Time` |  |
| `Unused` |  |
| `Unused2` |  |
| `Threat ID` |  |
| `Threat Name` |  |
| `Severity ID` |  |
| `Severity Name` |  |
| `Category ID` |  |
| `Category Name` |  |
| `FWLink` |  |
| `Status Code` |  |
| `Status Description` |  |
| `State` |  |
| `Source ID` |  |
| `Source Name` |  |
| `Process Name` |  |
| `Detection User` |  |
| `Unused3` |  |
| `Path` | Script file path |
| `Origin ID` |  |
| `Origin Name` |  |
| `Execution ID` |  |
| `Execution Name` |  |
| `Type ID` |  |
| `Type Name` |  |
| `Pre Execution Status` |  |
| `Action ID` |  |
| `Action Name` |  |
| `Unused4` |  |
| `Error Code` |  |
| `Error Description` |  |
| `Unused5` |  |
| `Post Clean Status` |  |
| `Additional Actions ID` |  |
| `Additional Actions String` |  |
| `Remediation User` |  |
| `Unused6` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
