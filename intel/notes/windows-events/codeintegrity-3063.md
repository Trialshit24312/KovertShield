---
title: CodeIntegrity 3063 — CreateSection
type: windows-event
tags:
- windows-event
- codeintegrity
aliases:
- '3063'
- CodeIntegrity 3063
- event 3063
- event id 3063
source: Windows 11 24H2 event manifests via nasbench/EVTX-ETW-Resources (MIT); field
  notes from OTRF OSSEM-DD (MIT)
---
# CodeIntegrity 3063 — CreateSection

**Log:** `Microsoft-Windows-CodeIntegrity/Operational` · **Provider:** Microsoft-Windows-CodeIntegrity · **Level:** Error

Blocked/unsigned driver and image loads, vulnerable-driver blocklist hits, HVCI/WDAC decisions.

**What Windows writes:**

> Code Integrity determined that a process ({ProcessNameBuffer}) attempted to load {FileNameBuffer} that did not meet the security requirements for {RequirementType}.

| Field | Meaning |
|---|---|
| `FileNameLength` |  |
| `FileNameBuffer` |  |
| `ProcessNameLength` |  |
| `ProcessNameBuffer` |  |
| `RequirementType` |  |
| `Status` | NTSTATUS failure code (e.g. 0xC000006D bad user/password) |

**Rules that use it:** 0 SigmaHQ and 0 Hayabusa rules in the Kovert Intel vault. Kovert Shield reads this log in the Threat Hunt scan (event-log hunt).

---
*From Microsoft's event manifests (via EVTX-ETW-Resources, MIT) and OSSEM (MIT).*
