---
title: Sysmon 255 — Error Report
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '255'
- Sysmon 255
- event 255
- event id 255
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 255 — Error Report

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Error

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

This event is generated when an **error occurred within Sysmon**. They can happen if the system is under heavy load and certain tasked could not be performed or a bug exists in the Sysmon service.

**What Windows writes:**

> Error report:
> UtcTime: {UtcTime}
> ID: {ID}
> Description: {Description}

| Field | Meaning |
|---|---|
| `UtcTime` |  |
| `ID` |  |
| `Description` |  |

**Rules that use it:** 1 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
