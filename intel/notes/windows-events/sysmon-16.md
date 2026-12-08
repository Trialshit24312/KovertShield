---
title: Sysmon 16 — Sysmon Config State Changed
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '16'
- Sysmon 16
- event 16
- event id 16
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 16 — Sysmon Config State Changed

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

This event logs when the local **sysmon configuration is updated**.

**What Windows writes:**

> Sysmon config state changed:
> UtcTime: {UtcTime}
> Configuration: {Configuration}
> ConfigurationFileHash: {ConfigurationFileHash}

| Field | Meaning |
|---|---|
| `UtcTime` | Time in UTC when event was created |
| `Configuration` | name of the sysmon config file being updated |
| `ConfigurationFileHash` | hash (SHA1) of the sysmon config file being updated |

**Rules that use it:** 1 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
