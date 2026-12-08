---
title: Sysmon 6 — Driver loaded
type: windows-event
tags:
- windows-event
- sysmon
aliases:
- '6'
- Sysmon 6
- event 6
- event id 6
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Sysmon 6 — Driver loaded

**Log:** `Microsoft-Windows-Sysmon/Operational` · **Provider:** Microsoft-Windows-Sysmon · **Level:** Information

Sysinternals Sysmon (free, Microsoft): the richest process, network, file and registry telemetry Windows can give a home PC.

The **driver loaded** events provides information about a driver being loaded on the system. The configured hashes are provided as well as signature information. The signature is created asynchronously for performance reasons and indicates if the file was removed after loading.

**What Windows writes:**

> Driver loaded:
> RuleName: {RuleName}
> UtcTime: {UtcTime}
> ImageLoaded: {ImageLoaded}
> Hashes: {Hashes}
> Signed: {Signed}
> Signature: {Signature}
> SignatureStatus: {SignatureStatus}

| Field | Meaning |
|---|---|
| `RuleName` | custom tag mapped to event. i.e ATT&CK technique ID |
| `UtcTime` | Time in UTC when event was created |
| `ImageLoaded` | full path of the driver loaded |
| `Hashes` | Hashes captured by sysmon driver |
| `Signed` | is the driver loaded signed |
| `Signature` | The signer |
| `SignatureStatus` | status of the signature (i.e valid) |

**Rules that use it:** 10 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads Sysmon's log in the Threat Hunt scan when Sysmon is installed.

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
