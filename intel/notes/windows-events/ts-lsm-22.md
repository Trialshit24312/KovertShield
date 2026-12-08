---
title: TS-LSM 22 — Remote Desktop Services
type: windows-event
tags:
- windows-event
- ts-lsm
aliases:
- '22'
- TS-LSM 22
- event 22
- event id 22
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# TS-LSM 22 — Remote Desktop Services

**Log:** `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` · **Provider:** Microsoft-Windows-TerminalServices-LocalSessionManager · **Level:** Information

Remote Desktop session logon/logoff/reconnect.

**What Windows writes:**

> Remote Desktop Services: Shell start notification received:
> User: {User}
> Session ID: {SessionID}
> Source Network Address: {Address}

| Field | Meaning |
|---|---|
| `User` | Account the process runs as |
| `SessionID` |  |
| `Address` |  |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
