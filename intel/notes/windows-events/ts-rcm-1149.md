---
title: TS-RCM 1149 — Remote Desktop Services
type: windows-event
tags:
- windows-event
- ts-rcm
aliases:
- '1149'
- TS-RCM 1149
- event 1149
- event id 1149
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# TS-RCM 1149 — Remote Desktop Services

**Log:** `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational` · **Provider:** Microsoft-Windows-TerminalServices-RemoteConnectionManager · **Level:** Information

Incoming RDP connection attempts.

**What Windows writes:**

> Remote Desktop Services: User authentication succeeded:
> User: {Param1}
> Domain: {Param2}
> Source Network Address: {Param3}

| Field | Meaning |
|---|---|
| `Param1` |  |
| `Param2` |  |
| `Param3` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
