---
title: Sysmon 4 — Sysmon service state changed
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '4'
- Sysmon 4
- event 4
- event id 4
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 4 — Sysmon service state changed

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

The **service state change** event reports the state of the Sysmon service (started or stopped).

**What Windows writes:**

> Sysmon service state changed:
> UtcTime: {UtcTime}
> State: {State}
> Version: {Version}
> SchemaVersion: {SchemaVersion}

| Field | Meaning |
|---|---|
| `UtcTime` | Time in UTC when event was created |
| `State` | sysmon service state (i.e. stopped) |
| `Version` | sysmon version |
| `SchemaVersion` | sysmon config schema version |

**Rules that use it:** 1 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
