---
title: Security 5156 — The Windows Filtering Platform has permitted a connection
type: windows-event
tags:
- windows-event
- security
aliases:
- '5156'
- Security 5156
- event 5156
- event id 5156
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# Security 5156 — The Windows Filtering Platform has permitted a connection

**Log:** `Security` · **Provider:** Microsoft-Windows-Security-Auditing · **Level:** Information

Windows' own audit log: logons, process creation (4688), account and policy changes, object access.

**What Windows writes:**

> The Windows Filtering Platform has permitted a connection.
> Application Information:
>  Process ID: {ProcessID}
>  Application Name: {Application}
> Network Information:
>  Direction: {Direction}
>  Source Address: {SourceAddress}
>  Source Port: {SourcePort}
>  Destination Address: {DestAddress}
>  Destination Port: {DestPort}
>  Protocol: {Protocol}
>  Interface Index: {InterfaceIndex}
> Filter Information:
>  Filter Origin: {FilterOrigin}
>  Filter Run-Time ID: {FilterRTID}
>  Layer Name: {LayerName}
>  Layer Run-Time ID: {LayerRTID}
>  Remote User ID: {RemoteUserID}
>  Remote Machine ID: {RemoteMachineID}

| Field | Meaning |
|---|---|
| `ProcessID` |  |
| `Application` |  |
| `Direction` |  |
| `SourceAddress` |  |
| `SourcePort` |  |
| `DestAddress` |  |
| `DestPort` |  |
| `Protocol` |  |
| `InterfaceIndex` |  |
| `FilterOrigin` |  |
| `FilterRTID` |  |
| `LayerName` |  |
| `LayerRTID` |  |
| `RemoteUserID` |  |
| `RemoteMachineID` |  |

**Rules that use it:** 3 SigmaHQ and 1 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
