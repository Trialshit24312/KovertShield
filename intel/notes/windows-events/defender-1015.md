---
title: Defender 1015 — Event 1015
type: windows-event
tags:
- windows-event
- defender
aliases:
- '1015'
- Defender 1015
- event 1015
- event id 1015
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Defender 1015 — Event 1015

**Log:** `Microsoft-Windows-Windows Defender/Operational` · **Provider:** Microsoft-Windows-Windows Defender · **Level:** Warning

Microsoft Defender Antivirus detections, actions, tamper and configuration changes.

**What Windows writes:**

> {Product Name} has detected a suspicious behavior.
>  Name: {Threat Name}
>  ID: {Threat ID}
>  Severity: {Severity Name}
>  Category: {Category Name}
>  Path Found: {Path Found}
>  Detection Origin: {Detection Origin}
>  Detection Type: {Detection Type}
>  Detection Source: {Detection Source}
>  Status: {Execution Status}
>  User: {Domain}\{User}
>  Process Name: {Process Name}
>  Security intelligence ID: {Security intelligence ID}
>  Security intelligence Version: {Security intelligence Version}
>  Engine Version: {Engine Version}
>  Fidelity Label: {FidelityLabel}
>  Target File Name: {TargetFileName}

| Field | Meaning |
|---|---|
| `Product Name` |  |
| `Product Version` |  |
| `Detection ID` |  |
| `Detection Source Index` |  |
| `Detection Source` |  |
| `Unused` |  |
| `Process Name` |  |
| `Domain` |  |
| `User` | Account the process runs as |
| `SID` |  |
| `Threat Name` |  |
| `Threat ID` |  |
| `Severity ID` |  |
| `Category ID` |  |
| `FWLink` |  |
| `Path Found` |  |
| `Detection Origin Index` |  |
| `Detection Origin` |  |
| `Execution Status Index` |  |
| `Execution Status` |  |
| `Detection Type Index` |  |
| `Detection Type` |  |
| `Unused2` |  |
| `Unused3` |  |
| `Severity Name` |  |
| `Category Name` |  |
| `Security intelligence Version` |  |
| `Engine Version` |  |
| `Process ID` |  |
| `Security intelligence ID` |  |
| `FidelityValue` |  |
| `FidelityLabel` |  |
| `Image File Hash` |  |
| `Unused4` |  |
| `Unused5` |  |
| `TargetFileName` |  |
| `TargetFileHash` |  |

**Rules that use it:** 1 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
